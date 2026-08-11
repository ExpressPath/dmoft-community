from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Protocol

from dmoft.errors import FountainDecodeError, RaptorQBackendError
from dmoft.fec.fountain import FountainSymbol
from dmoft.protocol import DEFAULT_RESOURCE_LIMITS, ResourceLimits

RFC6330_FEC_ENCODING_ID = 6
RFC6330_MAXIMUM_SOURCE_SYMBOLS = 56_403
RFC6330_MAXIMUM_SOURCE_BLOCKS = 255
RFC6330_MAXIMUM_ESI = 0xFF_FFFF
RFC6330_MAXIMUM_TRANSFER_LENGTH = 946_270_874_880


@dataclass(frozen=True, slots=True)
class RaptorQProfile:
    """DMOFT's constrained RFC 6330 transport parameters."""

    symbol_size: int = 512
    maximum_source_symbols_per_block: int = 1024
    sub_block_count: int = 1
    symbol_alignment: int = 4

    def __post_init__(self) -> None:
        if not 64 <= self.symbol_size <= 4096 or self.symbol_size % 16:
            raise ValueError("RaptorQ symbol size must be a multiple of 16 in 64..4096")
        if not 1 <= self.maximum_source_symbols_per_block <= RFC6330_MAXIMUM_SOURCE_SYMBOLS:
            raise ValueError("RaptorQ source-symbol bound must be in 1..56403")
        if self.sub_block_count != 1:
            raise ValueError("the current DMOFT RaptorQ profile fixes N to one sub-block")
        if self.symbol_alignment != 4:
            raise ValueError("the current DMOFT RaptorQ profile fixes Al to four octets")
        if self.symbol_size % self.symbol_alignment:
            raise ValueError("RaptorQ symbol size must be divisible by its alignment")


DMOFT_RAPTORQ_RFC6330 = RaptorQProfile()


@dataclass(frozen=True, slots=True)
class Partition:
    long_size: int
    short_size: int
    long_count: int
    short_count: int

    @property
    def block_sizes(self) -> tuple[int, ...]:
        return (self.long_size,) * self.long_count + (self.short_size,) * self.short_count


def partition(value: int, block_count: int) -> Partition:
    """Return RFC 6330 Partition[I, J] as (IL, IS, JL, JS)."""

    if type(value) is not int or value <= 0:
        raise ValueError("partition value must be a positive integer")
    if type(block_count) is not int or not 1 <= block_count <= value:
        raise ValueError("partition block count must be in 1..value")
    short_size, long_count = divmod(value, block_count)
    long_size = short_size + (1 if long_count else 0)
    short_count = block_count - long_count
    return Partition(long_size, short_size, long_count, short_count)


@dataclass(frozen=True, slots=True)
class RaptorQObjectTransmissionInformation:
    transfer_length: int
    symbol_size: int
    source_block_count: int
    sub_block_count: int
    symbol_alignment: int
    source_symbol_counts: tuple[int, ...]

    @classmethod
    def derive(
        cls,
        transfer_length: int,
        *,
        profile: RaptorQProfile = DMOFT_RAPTORQ_RFC6330,
        limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    ) -> RaptorQObjectTransmissionInformation:
        if (
            not 1
            <= transfer_length
            <= min(
                limits.maximum_object_size,
                0xFFFF_FFFF,
                RFC6330_MAXIMUM_TRANSFER_LENGTH,
            )
        ):
            raise ValueError("RaptorQ transfer length exceeds the DMOFT resource profile")
        block_limit = min(
            profile.maximum_source_symbols_per_block,
            limits.maximum_symbols_per_block,
            RFC6330_MAXIMUM_SOURCE_SYMBOLS,
        )
        total_symbols = _ceil_div(transfer_length, profile.symbol_size)
        source_block_count = _ceil_div(total_symbols, block_limit)
        return cls.from_fields(
            transfer_length,
            symbol_size=profile.symbol_size,
            source_block_count=source_block_count,
            profile=profile,
            limits=limits,
        )

    @classmethod
    def from_fields(
        cls,
        transfer_length: int,
        *,
        symbol_size: int,
        source_block_count: int,
        profile: RaptorQProfile = DMOFT_RAPTORQ_RFC6330,
        limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    ) -> RaptorQObjectTransmissionInformation:
        if symbol_size != profile.symbol_size:
            raise ValueError("RaptorQ symbol size does not match the negotiated profile")
        if (
            not 1
            <= transfer_length
            <= min(
                limits.maximum_object_size,
                0xFFFF_FFFF,
                RFC6330_MAXIMUM_TRANSFER_LENGTH,
            )
        ):
            raise ValueError("RaptorQ transfer length exceeds the DMOFT resource profile")
        if (
            not 1
            <= source_block_count
            <= min(
                RFC6330_MAXIMUM_SOURCE_BLOCKS,
                limits.maximum_source_blocks,
            )
        ):
            raise ValueError("RaptorQ source-block count must be in the negotiated bound")
        total_symbols = _ceil_div(transfer_length, symbol_size)
        if source_block_count > total_symbols:
            raise ValueError("RaptorQ source-block count exceeds the source-symbol count")
        block_partition = partition(total_symbols, source_block_count)
        source_symbol_counts = block_partition.block_sizes
        block_limit = min(
            profile.maximum_source_symbols_per_block,
            limits.maximum_symbols_per_block,
            RFC6330_MAXIMUM_SOURCE_SYMBOLS,
        )
        if max(source_symbol_counts) > block_limit:
            raise ValueError("RaptorQ source block exceeds the negotiated symbol bound")
        if max(source_symbol_counts) > limits.maximum_processed_symbols_per_block:
            raise ValueError("RaptorQ source block exceeds the processed-symbol limit")
        return cls(
            transfer_length=transfer_length,
            symbol_size=symbol_size,
            source_block_count=source_block_count,
            sub_block_count=profile.sub_block_count,
            symbol_alignment=profile.symbol_alignment,
            source_symbol_counts=source_symbol_counts,
        )

    @property
    def total_source_symbol_count(self) -> int:
        return sum(self.source_symbol_counts)

    @property
    def common_oti(self) -> bytes:
        return (
            self.transfer_length.to_bytes(5, "big") + b"\x00" + self.symbol_size.to_bytes(2, "big")
        )

    @property
    def scheme_specific_oti(self) -> bytes:
        return (
            self.source_block_count.to_bytes(1, "big")
            + self.sub_block_count.to_bytes(2, "big")
            + self.symbol_alignment.to_bytes(1, "big")
        )

    def source_symbol_count(self, source_block_number: int) -> int:
        if not 0 <= source_block_number < self.source_block_count:
            raise ValueError("RaptorQ source block number is out of range")
        return self.source_symbol_counts[source_block_number]

    def payload_id(self, source_block_number: int, encoding_symbol_identifier: int) -> bytes:
        self.source_symbol_count(source_block_number)
        _validate_esi(encoding_symbol_identifier)
        return source_block_number.to_bytes(1, "big") + encoding_symbol_identifier.to_bytes(
            3, "big"
        )


class RaptorQEncoderSession(Protocol):
    def encode_symbol(self, source_block_number: int, encoding_symbol_identifier: int) -> bytes:
        """Return exactly one RFC 6330 encoding symbol."""


class RaptorQDecoderSession(Protocol):
    def add_symbol(
        self,
        source_block_number: int,
        encoding_symbol_identifier: int,
        data: bytes,
    ) -> bool:
        """Accept a validated symbol and report whether it added useful information."""

    @property
    def can_recover_object(self) -> bool: ...

    def reconstruct(self) -> bytes:
        """Return the source object, optionally followed by zero padding."""


class RaptorQBackend(Protocol):
    fec_encoding_id: int

    def create_encoder(
        self,
        data: bytes,
        oti: RaptorQObjectTransmissionInformation,
    ) -> RaptorQEncoderSession: ...

    def create_decoder(
        self,
        oti: RaptorQObjectTransmissionInformation,
    ) -> RaptorQDecoderSession: ...


class RaptorQEncoderAdapter:
    """Validate and expose a reviewed RFC 6330 encoder through DMOFT's symbol API."""

    def __init__(
        self,
        data: bytes,
        *,
        session_id: bytes,
        backend: RaptorQBackend,
        profile: RaptorQProfile = DMOFT_RAPTORQ_RFC6330,
        limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    ) -> None:
        _validate_session_id(session_id)
        _validate_backend(backend)
        self.data = bytes(data)
        self.session_id = bytes(session_id)
        self.profile = profile
        self.oti = RaptorQObjectTransmissionInformation.derive(
            len(self.data), profile=profile, limits=limits
        )
        self._source_blocks = _source_blocks(self.data, self.oti)
        try:
            self._backend = backend.create_encoder(self.data, self.oti)
        except Exception as error:
            raise RaptorQBackendError("RaptorQ backend encoder initialization failed") from error

    @property
    def object_length(self) -> int:
        return self.oti.transfer_length

    @property
    def source_block_count(self) -> int:
        return self.oti.source_block_count

    @property
    def total_source_symbol_count(self) -> int:
        return self.oti.total_source_symbol_count

    def source_symbol_count(self, source_block_number: int) -> int:
        return self.oti.source_symbol_count(source_block_number)

    def symbol(
        self,
        source_block_number: int,
        encoding_symbol_identifier: int,
    ) -> FountainSymbol:
        source_count = self.oti.source_symbol_count(source_block_number)
        _validate_esi(encoding_symbol_identifier)
        try:
            encoded = bytes(
                self._backend.encode_symbol(source_block_number, encoding_symbol_identifier)
            )
        except Exception as error:
            raise RaptorQBackendError("RaptorQ backend symbol generation failed") from error
        if len(encoded) != self.profile.symbol_size:
            raise RaptorQBackendError("RaptorQ backend returned a symbol with the wrong size")
        if encoding_symbol_identifier < source_count:
            expected = self._source_blocks[source_block_number][encoding_symbol_identifier]
            if encoded != expected:
                raise RaptorQBackendError(
                    "RaptorQ backend violated the RFC 6330 systematic-symbol mapping"
                )
        return FountainSymbol(
            source_block_number=source_block_number,
            encoding_symbol_identifier=encoding_symbol_identifier,
            source_symbol_count=source_count,
            symbol_size=self.profile.symbol_size,
            data=encoded,
        )

    def systematic_symbols(self) -> list[FountainSymbol]:
        return [
            self.symbol(block_number, symbol_index)
            for block_number, block in enumerate(self._source_blocks)
            for symbol_index in range(len(block))
        ]


class RaptorQDecoderAdapter:
    """Bound and validate symbols before passing them to an RFC 6330 backend."""

    def __init__(
        self,
        *,
        object_length: int,
        session_id: bytes,
        symbol_size: int,
        source_block_count: int,
        backend: RaptorQBackend,
        profile: RaptorQProfile = DMOFT_RAPTORQ_RFC6330,
        limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    ) -> None:
        _validate_session_id(session_id)
        _validate_backend(backend)
        self.object_length = object_length
        self.session_id = bytes(session_id)
        self.symbol_size = symbol_size
        self.source_block_count = source_block_count
        self.profile = profile
        self.oti = RaptorQObjectTransmissionInformation.from_fields(
            object_length,
            symbol_size=symbol_size,
            source_block_count=source_block_count,
            profile=profile,
            limits=limits,
        )
        self.maximum_processed_symbols_per_block = limits.maximum_processed_symbols_per_block
        try:
            self._backend = backend.create_decoder(self.oti)
        except Exception as error:
            raise RaptorQBackendError("RaptorQ backend decoder initialization failed") from error
        self._seen: dict[tuple[int, int], bytes] = {}
        self._processed_per_block = [0] * source_block_count
        self._accepted_symbol_count = 0

    def source_symbol_count(self, source_block_number: int) -> int:
        return self.oti.source_symbol_count(source_block_number)

    def add_symbol(self, symbol: FountainSymbol) -> bool:
        expected_count = self.oti.source_symbol_count(symbol.source_block_number)
        _validate_esi_for_decode(symbol.encoding_symbol_identifier)
        if symbol.source_symbol_count != expected_count:
            raise FountainDecodeError("RaptorQ source-symbol count does not match the OTI")
        if symbol.symbol_size != self.symbol_size or len(symbol.data) != self.symbol_size:
            raise FountainDecodeError("RaptorQ symbol size does not match the session")
        identity = (symbol.source_block_number, symbol.encoding_symbol_identifier)
        digest = hashlib.sha256(symbol.data).digest()
        previous = self._seen.get(identity)
        if previous is not None:
            if previous != digest:
                raise FountainDecodeError("RaptorQ symbol ID was reused with different data")
            return False
        processed = self._processed_per_block[symbol.source_block_number]
        if processed >= self.maximum_processed_symbols_per_block:
            raise FountainDecodeError("processed-symbol limit exceeded for RaptorQ source block")
        try:
            accepted = self._backend.add_symbol(
                symbol.source_block_number,
                symbol.encoding_symbol_identifier,
                bytes(symbol.data),
            )
        except Exception as error:
            raise FountainDecodeError("RaptorQ backend rejected the validated symbol") from error
        if type(accepted) is not bool:
            raise FountainDecodeError("RaptorQ backend returned a non-boolean acceptance result")
        self._seen[identity] = digest
        self._processed_per_block[symbol.source_block_number] += 1
        if accepted:
            self._accepted_symbol_count = min(
                self.oti.total_source_symbol_count,
                self._accepted_symbol_count + 1,
            )
        return accepted

    @property
    def can_recover_object(self) -> bool:
        try:
            value = self._backend.can_recover_object
        except Exception as error:
            raise FountainDecodeError("RaptorQ backend recovery-state query failed") from error
        if type(value) is not bool:
            raise FountainDecodeError("RaptorQ backend returned a non-boolean recovery state")
        return value

    @property
    def accepted_symbol_count(self) -> int:
        return self._accepted_symbol_count

    @property
    def estimated_progress(self) -> float:
        return min(1.0, self.accepted_symbol_count / self.oti.total_source_symbol_count)

    def reconstruct(self) -> bytes:
        if not self.can_recover_object:
            raise FountainDecodeError("not enough RaptorQ symbols to reconstruct the object")
        try:
            recovered = bytes(self._backend.reconstruct())
        except Exception as error:
            raise FountainDecodeError("RaptorQ backend reconstruction failed") from error
        maximum_padded_length = self.oti.total_source_symbol_count * self.symbol_size
        if not self.object_length <= len(recovered) <= maximum_padded_length:
            raise FountainDecodeError("RaptorQ backend returned an invalid object length")
        if any(recovered[self.object_length :]):
            raise FountainDecodeError("RaptorQ backend returned non-zero terminal padding")
        return recovered[: self.object_length]


def _source_blocks(
    data: bytes,
    oti: RaptorQObjectTransmissionInformation,
) -> tuple[tuple[bytes, ...], ...]:
    blocks: list[tuple[bytes, ...]] = []
    offset = 0
    for source_count in oti.source_symbol_counts:
        symbols: list[bytes] = []
        for _ in range(source_count):
            symbol = data[offset : offset + oti.symbol_size]
            symbols.append(symbol.ljust(oti.symbol_size, b"\x00"))
            offset += oti.symbol_size
        blocks.append(tuple(symbols))
    return tuple(blocks)


def _validate_backend(backend: RaptorQBackend) -> None:
    if type(getattr(backend, "fec_encoding_id", None)) is not int:
        raise RaptorQBackendError("RaptorQ backend must declare an integer FEC Encoding ID")
    if backend.fec_encoding_id != RFC6330_FEC_ENCODING_ID:
        raise RaptorQBackendError("RaptorQ backend does not declare RFC 6330 FEC Encoding ID 6")


def _validate_session_id(session_id: bytes) -> None:
    if type(session_id) is not bytes or len(session_id) != 16:
        raise ValueError("session_id must be exactly 16 bytes")


def _validate_esi(encoding_symbol_identifier: int) -> None:
    if type(encoding_symbol_identifier) is not int or not (
        0 <= encoding_symbol_identifier <= RFC6330_MAXIMUM_ESI
    ):
        raise ValueError("RaptorQ encoding-symbol identifier must fit in 24 bits")


def _validate_esi_for_decode(encoding_symbol_identifier: int) -> None:
    try:
        _validate_esi(encoding_symbol_identifier)
    except ValueError as error:
        raise FountainDecodeError(str(error)) from error


def _ceil_div(dividend: int, divisor: int) -> int:
    return (dividend + divisor - 1) // divisor
