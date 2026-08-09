import struct
import zlib
from dataclasses import replace

import pytest

from dmoft.errors import FrameHeaderError
from dmoft.fec.inner import DMOFT_RS_240_200
from dmoft.optical.layout import DMOFT_C4_R1_STATIC_LAYOUT
from dmoft.optical.transport_header import (
    TRANSPORT_HEADER_PROFILE,
    TransportFrameHeader,
    decode_transport_header_bits,
    encode_transport_header_bits,
)
from dmoft.protocol import FrameType, OuterFecId, TransferMode


def _header() -> TransportFrameHeader:
    return TransportFrameHeader.for_payload(
        bytes(1024),
        frame_type=FrameType.SYSTEMATIC,
        transfer_mode=TransferMode.HYBRID,
        session_id=bytes(range(16)),
        frame_sequence_number=7,
        source_block_number=0,
        encoding_symbol_identifier=0,
        payload_symbol_count=2,
        symbol_size=512,
        source_block_count=1,
        object_length=777,
    )


def test_transport_header_binary_round_trip() -> None:
    header = _header()

    assert TransportFrameHeader.from_bytes(header.to_bytes()) == header
    assert decode_transport_header_bits(encode_transport_header_bits(header)) == header


def test_transport_header_carries_constrained_rfc6330_identifier() -> None:
    header = replace(_header(), outer_fec_profile=OuterFecId.RAPTORQ_RFC6330)

    assert TransportFrameHeader.from_bytes(header.to_bytes()) == header
    with pytest.raises(FrameHeaderError, match="24 bits"):
        replace(header, encoding_symbol_identifier=0xFF_FFFF, payload_symbol_count=2).to_bytes()


def test_transport_header_frozen_encoded_codeword() -> None:
    encoded = _bits_to_bytes(encode_transport_header_bits(_header()))

    assert encoded.hex() == (
        "444d4f4600020101000102030405060708090a0b0c0d0e0f0000000700000000"
        "0000000202000001000003090101010100000400efb5af2e4028b1631c165d0d"
        "b0145fa55d2426bee501d70e4538db688ad793b3"
    )
    assert len(encoded) * 8 == DMOFT_C4_R1_STATIC_LAYOUT.header_block_capacity
    assert TRANSPORT_HEADER_PROFILE.field_exponent == DMOFT_RS_240_200.field_exponent
    assert TRANSPORT_HEADER_PROFILE.primitive_polynomial == DMOFT_RS_240_200.primitive_polynomial
    assert TRANSPORT_HEADER_PROFILE.generator == DMOFT_RS_240_200.generator
    assert (
        TRANSPORT_HEADER_PROFILE.first_consecutive_root == DMOFT_RS_240_200.first_consecutive_root
    )


def test_transport_header_rs_repairs_twelve_byte_errors() -> None:
    header = _header()
    bits = list(encode_transport_header_bits(header))
    for byte_index in range(12):
        bits[byte_index * 8] ^= 1

    assert decode_transport_header_bits(tuple(bits)) == header


def test_transport_header_rs_repairs_twenty_four_known_byte_erasures() -> None:
    header = _header()
    bits = list(encode_transport_header_bits(header))
    erasure_bits = tuple(byte_index * 8 for byte_index in range(24))
    for position in erasure_bits:
        bits[position] ^= 1

    assert (
        decode_transport_header_bits(
            tuple(bits),
            erasure_bit_positions=erasure_bits,
        )
        == header
    )


def test_transport_header_rejects_corruption_beyond_bound() -> None:
    bits = list(encode_transport_header_bits(_header()))
    for byte_index in range(13):
        bits[byte_index * 8] ^= 1

    with pytest.raises(FrameHeaderError):
        decode_transport_header_bits(tuple(bits))


def test_transport_header_rejects_noncanonical_bit_length() -> None:
    bits = encode_transport_header_bits(_header())

    with pytest.raises(FrameHeaderError, match="exactly 672 bits"):
        decode_transport_header_bits((*bits, 0))


@pytest.mark.parametrize("erasure_bits", [(0, 0), (672,), (True,)])
def test_transport_header_rejects_invalid_erasure_coordinates(
    erasure_bits: tuple[int, ...],
) -> None:
    with pytest.raises(FrameHeaderError, match="erasure position"):
        decode_transport_header_bits(
            encode_transport_header_bits(_header()),
            erasure_bit_positions=erasure_bits,
        )


def test_transport_header_rejects_layout_with_wrong_header_capacity() -> None:
    layout = replace(DMOFT_C4_R1_STATIC_LAYOUT, header_height_modules=10)

    with pytest.raises(FrameHeaderError, match="exactly 672"):
        encode_transport_header_bits(_header(), layout=layout)


def test_transport_header_rejects_partial_header_blocks() -> None:
    layout = replace(DMOFT_C4_R1_STATIC_LAYOUT, header_width_modules=225)

    with pytest.raises(FrameHeaderError, match="positive multiples"):
        encode_transport_header_bits(_header(), layout=layout)


def test_transport_header_rejects_invalid_wire_scalars() -> None:
    with pytest.raises(FrameHeaderError, match="unknown frame type"):
        replace(_header(), frame_type=0).to_bytes()  # type: ignore[arg-type]
    with pytest.raises(FrameHeaderError, match="unsigned 32-bit"):
        replace(_header(), frame_sequence_number=True).to_bytes()
    with pytest.raises(FrameHeaderError, match="ESI space"):
        replace(_header(), encoding_symbol_identifier=0xFFFFFFFF).to_bytes()


def test_transport_header_rejects_unknown_wire_enum_after_crc_validation() -> None:
    encoded = bytearray(_header().to_bytes())
    encoded[6] = 0xFF
    encoded[-4:] = struct.pack(">I", zlib.crc32(encoded[:-4]) & 0xFFFFFFFF)

    with pytest.raises(FrameHeaderError, match="unknown enum"):
        TransportFrameHeader.from_bytes(bytes(encoded))


def test_transport_header_rejects_inconsistent_dimensions() -> None:
    with pytest.raises(FrameHeaderError, match="symbol count"):
        TransportFrameHeader.for_payload(
            bytes(513),
            frame_type=FrameType.SYSTEMATIC,
            transfer_mode=TransferMode.DYNAMIC,
            session_id=bytes(16),
            frame_sequence_number=0,
            source_block_number=0,
            encoding_symbol_identifier=0,
            payload_symbol_count=1,
            symbol_size=512,
            source_block_count=1,
            object_length=1,
        )


def _bits_to_bytes(bits: tuple[int, ...]) -> bytes:
    return bytes(
        sum(bits[offset + bit] << (7 - bit) for bit in range(8))
        for offset in range(0, len(bits), 8)
    )
