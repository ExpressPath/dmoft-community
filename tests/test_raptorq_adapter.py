from __future__ import annotations

from dataclasses import replace

import pytest

from dmoft.errors import FountainDecodeError, RaptorQBackendError
from dmoft.fec import (
    RFC6330_FEC_ENCODING_ID,
    RaptorQDecoderAdapter,
    RaptorQEncoderAdapter,
    RaptorQObjectTransmissionInformation,
    RaptorQProfile,
    partition,
)
from dmoft.protocol import DEFAULT_RESOURCE_LIMITS
from dmoft.protocol.constants import OuterFecId
from dmoft.transfer import DynamicTransferGenerator, DynamicTransferReceiver

SESSION_ID = bytes.fromhex("102132435465768798a9bacbdcedfe0f")


class _SystematicEncoder:
    def __init__(self, data: bytes, oti: RaptorQObjectTransmissionInformation) -> None:
        self._blocks: list[list[bytes]] = []
        offset = 0
        for count in oti.source_symbol_counts:
            block: list[bytes] = []
            for _ in range(count):
                block.append(
                    data[offset : offset + oti.symbol_size].ljust(oti.symbol_size, b"\x00")
                )
                offset += oti.symbol_size
            self._blocks.append(block)

    def encode_symbol(self, source_block_number: int, encoding_symbol_identifier: int) -> bytes:
        block = self._blocks[source_block_number]
        if encoding_symbol_identifier < len(block):
            return block[encoding_symbol_identifier]
        value = bytearray(len(block[0]))
        for symbol in block:
            for index, byte in enumerate(symbol):
                value[index] ^= byte
        return bytes(value)


class _SystematicDecoder:
    def __init__(self, oti: RaptorQObjectTransmissionInformation) -> None:
        self._oti = oti
        self._symbols: dict[tuple[int, int], bytes] = {}

    def add_symbol(self, source_block_number: int, esi: int, data: bytes) -> bool:
        if esi >= self._oti.source_symbol_count(source_block_number):
            return False
        self._symbols[(source_block_number, esi)] = data
        return True

    @property
    def can_recover_object(self) -> bool:
        return all(
            (block, esi) in self._symbols
            for block, count in enumerate(self._oti.source_symbol_counts)
            for esi in range(count)
        )

    def reconstruct(self) -> bytes:
        return b"".join(
            self._symbols[(block, esi)]
            for block, count in enumerate(self._oti.source_symbol_counts)
            for esi in range(count)
        )


class _SystematicBackend:
    fec_encoding_id = RFC6330_FEC_ENCODING_ID

    def create_encoder(
        self, data: bytes, oti: RaptorQObjectTransmissionInformation
    ) -> _SystematicEncoder:
        return _SystematicEncoder(data, oti)

    def create_decoder(self, oti: RaptorQObjectTransmissionInformation) -> _SystematicDecoder:
        return _SystematicDecoder(oti)


def test_rfc_partition_and_oti_serialization() -> None:
    result = partition(10, 3)

    assert (result.long_size, result.short_size, result.long_count, result.short_count) == (
        4,
        3,
        1,
        2,
    )
    profile = RaptorQProfile(symbol_size=64, maximum_source_symbols_per_block=4)
    oti = RaptorQObjectTransmissionInformation.derive(641, profile=profile)
    assert oti.source_symbol_counts == (4, 4, 3)
    assert oti.common_oti == bytes.fromhex("0000000281000040")
    assert oti.scheme_specific_oti == bytes.fromhex("03000104")
    assert oti.payload_id(2, 0x010203) == bytes.fromhex("02010203")


def test_adapter_round_trip_with_injected_backend() -> None:
    profile = RaptorQProfile(symbol_size=64, maximum_source_symbols_per_block=4)
    data = bytes((index * 29) & 0xFF for index in range(641))
    backend = _SystematicBackend()
    encoder = RaptorQEncoderAdapter(
        data,
        session_id=SESSION_ID,
        profile=profile,
        backend=backend,
    )
    decoder = RaptorQDecoderAdapter(
        object_length=len(data),
        session_id=SESSION_ID,
        symbol_size=profile.symbol_size,
        source_block_count=encoder.source_block_count,
        profile=profile,
        backend=backend,
    )

    for symbol in reversed(encoder.systematic_symbols()):
        assert decoder.add_symbol(symbol)

    assert decoder.can_recover_object
    assert decoder.accepted_symbol_count == encoder.total_source_symbol_count
    assert decoder.reconstruct() == data


def test_dynamic_stream_uses_explicit_raptorq_backend_end_to_end() -> None:
    profile = RaptorQProfile(symbol_size=64, maximum_source_symbols_per_block=4)
    data = bytes((index * 17) & 0xFF for index in range(641))
    backend = _SystematicBackend()
    generator = DynamicTransferGenerator(
        data,
        session_id=SESSION_ID,
        outer_fec_profile=OuterFecId.RAPTORQ_RFC6330,
        raptorq_backend=backend,
        raptorq_profile=profile,
    )
    receiver = DynamicTransferReceiver(
        expected_session_id=SESSION_ID,
        raptorq_backend=backend,
        raptorq_profile=profile,
    )

    for _ in range(generator.initial_packet_count):
        packet = generator.next_packet()
        assert packet.header.outer_fec_profile is OuterFecId.RAPTORQ_RFC6330
        receiver.add_packet(packet)
        if receiver.can_recover_object:
            break

    assert receiver.can_recover_object
    assert receiver.reconstruct() == data


def test_dynamic_raptorq_stream_requires_an_explicit_backend() -> None:
    with pytest.raises(ValueError, match="explicitly configured backend"):
        DynamicTransferGenerator(
            bytes(64),
            session_id=SESSION_ID,
            outer_fec_profile=OuterFecId.RAPTORQ_RFC6330,
        )


def test_decoder_deduplicates_and_rejects_conflicting_symbol_reuse() -> None:
    profile = RaptorQProfile(symbol_size=64)
    backend = _SystematicBackend()
    encoder = RaptorQEncoderAdapter(
        bytes(100), session_id=SESSION_ID, profile=profile, backend=backend
    )
    decoder = RaptorQDecoderAdapter(
        object_length=100,
        session_id=SESSION_ID,
        symbol_size=64,
        source_block_count=1,
        profile=profile,
        backend=backend,
    )
    symbol = encoder.symbol(0, 0)

    assert decoder.add_symbol(symbol)
    assert not decoder.add_symbol(symbol)
    with pytest.raises(FountainDecodeError, match="reused with different data"):
        decoder.add_symbol(replace(symbol, data=bytes([symbol.data[0] ^ 1]) + symbol.data[1:]))


def test_backend_and_resource_constraints_fail_closed() -> None:
    class _WrongBackend(_SystematicBackend):
        fec_encoding_id = 5

    with pytest.raises(RaptorQBackendError, match="Encoding ID 6"):
        RaptorQEncoderAdapter(bytes(64), session_id=SESSION_ID, backend=_WrongBackend())

    constrained = replace(DEFAULT_RESOURCE_LIMITS, maximum_symbols_per_block=2)
    profile = RaptorQProfile(symbol_size=64, maximum_source_symbols_per_block=4)
    oti = RaptorQObjectTransmissionInformation.derive(
        5 * 64,
        profile=profile,
        limits=constrained,
    )
    assert oti.source_symbol_counts == (2, 2, 1)


def test_encoder_rejects_non_systematic_backend_output() -> None:
    class _CorruptEncoder(_SystematicEncoder):
        def encode_symbol(self, source_block_number: int, esi: int) -> bytes:
            return bytes(len(super().encode_symbol(source_block_number, esi)))

    class _CorruptBackend(_SystematicBackend):
        def create_encoder(
            self, data: bytes, oti: RaptorQObjectTransmissionInformation
        ) -> _CorruptEncoder:
            return _CorruptEncoder(data, oti)

    encoder = RaptorQEncoderAdapter(
        b"not all zero",
        session_id=SESSION_ID,
        backend=_CorruptBackend(),
    )
    with pytest.raises(RaptorQBackendError, match="systematic-symbol"):
        encoder.symbol(0, 0)
