from __future__ import annotations

import hashlib
from bisect import bisect_right
from dataclasses import dataclass
from decimal import ROUND_FLOOR, ROUND_HALF_EVEN, Decimal, localcontext
from functools import lru_cache

from dmoft.errors import FountainDecodeError
from dmoft.protocol import DEFAULT_RESOURCE_LIMITS, ResourceLimits

_XF1_DOMAIN = b"DMOFT-XF1-COEFFICIENTS-v1\x00"
_FIXED_POINT_TOTAL = 1 << 64
_MIN_SYMBOL_SIZE = 64
_MAX_SYMBOL_SIZE = 4096
_MAX_SOURCE_SYMBOLS = 1024
_MAX_SOURCE_BLOCKS = 1 << 16
_MAX_ENCODING_SYMBOL_IDENTIFIER = 0xFFFFFFFF
_DECIMAL_PRECISION = 80
_PROCESSED_SYMBOL_MULTIPLIER = 4
_MIN_PROCESSED_SYMBOL_LIMIT = 64


@dataclass(frozen=True, slots=True)
class FountainProfile:
    """Transport parameters for the DMOFT-XF1 systematic XOR fountain."""

    symbol_size: int = 512
    maximum_source_symbols_per_block: int = _MAX_SOURCE_SYMBOLS

    def __post_init__(self) -> None:
        if not _MIN_SYMBOL_SIZE <= self.symbol_size <= _MAX_SYMBOL_SIZE:
            raise ValueError("symbol size must be in the range 64..4096")
        if self.symbol_size % 16:
            raise ValueError("symbol size must be a multiple of 16")
        if not 1 <= self.maximum_source_symbols_per_block <= _MAX_SOURCE_SYMBOLS:
            raise ValueError("source-symbol bound must be in the range 1..1024")


DMOFT_XF1 = FountainProfile()
# Compatibility name for the protocol enum and callers created before the XF1 name was frozen.
DMOFT_SYSTEMATIC_LT_V1 = DMOFT_XF1


@dataclass(frozen=True, slots=True)
class FountainSymbol:
    source_block_number: int
    encoding_symbol_identifier: int
    source_symbol_count: int
    symbol_size: int
    data: bytes

    @property
    def is_systematic(self) -> bool:
        return self.encoding_symbol_identifier < self.source_symbol_count


class FountainEncoder:
    """Deterministic DMOFT-XF1 encoder.

    XF1 sends the source symbols unchanged, followed by robust-Soliton-derived
    XOR equations. It is a DMOFT-specific code and is not RFC 6330 RaptorQ.
    """

    def __init__(
        self,
        data: bytes,
        *,
        session_id: bytes,
        profile: FountainProfile = DMOFT_XF1,
        limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    ) -> None:
        if len(session_id) != 16:
            raise ValueError("session_id must be 16 bytes")
        if not data:
            raise ValueError("outer-FEC object must not be empty")
        if len(data) > limits.maximum_object_size:
            raise ValueError("object exceeds configured resource limit")
        if profile.symbol_size > limits.maximum_symbol_size:
            raise ValueError("symbol size exceeds configured resource limit")

        block_limit = min(
            profile.maximum_source_symbols_per_block,
            limits.maximum_symbols_per_block,
        )
        total_symbols = _ceil_div(len(data), profile.symbol_size)
        source_block_count = _ceil_div(total_symbols, block_limit)
        if source_block_count > min(limits.maximum_source_blocks, _MAX_SOURCE_BLOCKS):
            raise ValueError("source block count exceeds configured resource limit")

        self.data = bytes(data)
        self.session_id = bytes(session_id)
        self.profile = profile
        self._block_counts = _balanced_block_counts(total_symbols, source_block_count)
        self._blocks = self._build_blocks()

    @property
    def object_length(self) -> int:
        return len(self.data)

    @property
    def source_block_count(self) -> int:
        return len(self._blocks)

    @property
    def total_source_symbol_count(self) -> int:
        return sum(self._block_counts)

    def source_symbol_count(self, source_block_number: int) -> int:
        return len(self._get_block(source_block_number))

    def symbol(
        self,
        source_block_number: int,
        encoding_symbol_identifier: int,
    ) -> FountainSymbol:
        block = self._get_block(source_block_number)
        mask = coefficient_mask(
            session_id=self.session_id,
            source_block_number=source_block_number,
            encoding_symbol_identifier=encoding_symbol_identifier,
            source_symbol_count=len(block),
            profile=self.profile,
        )
        encoded = 0
        remaining = mask
        while remaining:
            lowest = remaining & -remaining
            source_index = lowest.bit_length() - 1
            encoded ^= int.from_bytes(block[source_index], "big")
            remaining ^= lowest
        return FountainSymbol(
            source_block_number=source_block_number,
            encoding_symbol_identifier=encoding_symbol_identifier,
            source_symbol_count=len(block),
            symbol_size=self.profile.symbol_size,
            data=encoded.to_bytes(self.profile.symbol_size, "big"),
        )

    def systematic_symbols(self) -> list[FountainSymbol]:
        return [
            self.symbol(block_number, symbol_index)
            for block_number, block in enumerate(self._blocks)
            for symbol_index in range(len(block))
        ]

    def _build_blocks(self) -> tuple[tuple[bytes, ...], ...]:
        blocks: list[tuple[bytes, ...]] = []
        global_symbol_index = 0
        for source_symbol_count in self._block_counts:
            symbols: list[bytes] = []
            for _ in range(source_symbol_count):
                start = global_symbol_index * self.profile.symbol_size
                symbol = self.data[start : start + self.profile.symbol_size]
                symbols.append(symbol.ljust(self.profile.symbol_size, b"\x00"))
                global_symbol_index += 1
            blocks.append(tuple(symbols))
        return tuple(blocks)

    def _get_block(self, source_block_number: int) -> tuple[bytes, ...]:
        if not 0 <= source_block_number < len(self._blocks):
            raise ValueError("source block number is out of range")
        return self._blocks[source_block_number]


class FountainDecoder:
    def __init__(
        self,
        *,
        object_length: int,
        session_id: bytes,
        symbol_size: int,
        source_block_count: int,
        profile: FountainProfile = DMOFT_XF1,
        limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    ) -> None:
        if not 1 <= object_length <= limits.maximum_object_size:
            raise ValueError("object length exceeds configured resource limit")
        if len(session_id) != 16:
            raise ValueError("session_id must be 16 bytes")
        if symbol_size != profile.symbol_size:
            raise ValueError("symbol size does not match the outer-FEC profile")
        if symbol_size > limits.maximum_symbol_size:
            raise ValueError("symbol size exceeds configured resource limit")
        if not 1 <= source_block_count <= min(limits.maximum_source_blocks, _MAX_SOURCE_BLOCKS):
            raise ValueError("source block count exceeds configured resource limit")

        total_symbols = _ceil_div(object_length, symbol_size)
        if source_block_count > total_symbols:
            raise ValueError("source block count exceeds the number of source symbols")
        block_counts = _balanced_block_counts(total_symbols, source_block_count)
        maximum_block_size = max(block_counts)
        if maximum_block_size > profile.maximum_source_symbols_per_block:
            raise ValueError("source block exceeds the outer-FEC profile")
        if maximum_block_size > limits.maximum_symbols_per_block:
            raise ValueError("source block exceeds configured resource limit")
        if maximum_block_size > limits.maximum_processed_symbols_per_block:
            raise ValueError("source block exceeds the configured processed-symbol limit")

        self.object_length = object_length
        self.session_id = bytes(session_id)
        self.symbol_size = symbol_size
        self.source_block_count = source_block_count
        self.profile = profile
        self.maximum_processed_symbols_per_block = limits.maximum_processed_symbols_per_block
        self._block_counts = block_counts
        self._blocks: dict[int, _BlockDecoder] = {}

    def source_symbol_count(self, source_block_number: int) -> int:
        if not 0 <= source_block_number < self.source_block_count:
            raise ValueError("source block number is out of range")
        return self._block_counts[source_block_number]

    def add_symbol(self, symbol: FountainSymbol) -> bool:
        if not 0 <= symbol.source_block_number < self.source_block_count:
            raise FountainDecodeError("source block number is out of range")
        if not 0 <= symbol.encoding_symbol_identifier <= _MAX_ENCODING_SYMBOL_IDENTIFIER:
            raise FountainDecodeError("encoding symbol identifier is out of range")
        if symbol.symbol_size != self.symbol_size or len(symbol.data) != self.symbol_size:
            raise FountainDecodeError("fountain symbol size does not match the session")

        expected_count = self._block_counts[symbol.source_block_number]
        if symbol.source_symbol_count != expected_count:
            raise FountainDecodeError("source symbol count does not match the balanced partition")

        block = self._blocks.get(symbol.source_block_number)
        if block is None:
            block = _BlockDecoder(
                expected_count,
                self.symbol_size,
                maximum_processed_symbols=min(
                    self.maximum_processed_symbols_per_block,
                    max(
                        _MIN_PROCESSED_SYMBOL_LIMIT,
                        _PROCESSED_SYMBOL_MULTIPLIER * expected_count,
                    ),
                ),
            )
            self._blocks[symbol.source_block_number] = block

        mask = coefficient_mask(
            session_id=self.session_id,
            source_block_number=symbol.source_block_number,
            encoding_symbol_identifier=symbol.encoding_symbol_identifier,
            source_symbol_count=expected_count,
            profile=self.profile,
        )
        return block.add(mask, symbol.data)

    @property
    def can_recover_object(self) -> bool:
        return len(self._blocks) == self.source_block_count and all(
            block.is_complete for block in self._blocks.values()
        )

    @property
    def accepted_symbol_count(self) -> int:
        return sum(block.rank for block in self._blocks.values())

    @property
    def estimated_progress(self) -> float:
        expected_symbols = sum(self._block_counts)
        return min(1.0, self.accepted_symbol_count / expected_symbols)

    def reconstruct(self) -> bytes:
        if not self.can_recover_object:
            raise FountainDecodeError("not enough independent symbols to reconstruct the object")
        recovered = b"".join(
            symbol
            for block_number in range(self.source_block_count)
            for symbol in self._blocks[block_number].recover()
        )
        return recovered[: self.object_length]


class _BlockDecoder:
    def __init__(
        self,
        source_symbol_count: int,
        symbol_size: int,
        *,
        maximum_processed_symbols: int,
    ) -> None:
        self.source_symbol_count = source_symbol_count
        self.symbol_size = symbol_size
        self.processed_symbol_count = 0
        self.maximum_processed_symbols = maximum_processed_symbols
        self._pivots: list[tuple[int, int] | None] = [None] * source_symbol_count
        self._rank = 0

    @property
    def rank(self) -> int:
        return self._rank

    @property
    def is_complete(self) -> bool:
        return self.rank == self.source_symbol_count

    def add(self, mask: int, data: bytes) -> bool:
        if mask <= 0 or mask.bit_length() > self.source_symbol_count:
            raise FountainDecodeError("coefficient mask is outside the source block")
        if len(data) != self.symbol_size:
            raise FountainDecodeError("equation payload has the wrong size")
        if self.processed_symbol_count >= self.maximum_processed_symbols:
            raise FountainDecodeError("processed-symbol limit exceeded for source block")
        self.processed_symbol_count += 1

        reduced_mask = mask
        reduced_value = int.from_bytes(data, "big")
        while reduced_mask:
            pivot = reduced_mask.bit_length() - 1
            existing = self._pivots[pivot]
            if existing is None:
                self._pivots[pivot] = (reduced_mask, reduced_value)
                self._rank += 1
                return True
            existing_mask, existing_value = existing
            reduced_mask ^= existing_mask
            reduced_value ^= existing_value

        if reduced_value:
            raise FountainDecodeError("inconsistent fountain equations detected")
        return False

    def recover(self) -> tuple[bytes, ...]:
        if not self.is_complete:
            raise FountainDecodeError("source block is not yet complete")

        recovered = [0] * self.source_symbol_count
        for pivot in range(self.source_symbol_count):
            equation = self._pivots[pivot]
            if equation is None:
                raise FountainDecodeError("source block basis is incomplete")
            mask, value = equation
            lower_coefficients = mask & ((1 << pivot) - 1)
            while lower_coefficients:
                lowest = lower_coefficients & -lower_coefficients
                source_index = lowest.bit_length() - 1
                value ^= recovered[source_index]
                lower_coefficients ^= lowest
            recovered[pivot] = value
        return tuple(value.to_bytes(self.symbol_size, "big") for value in recovered)


def coefficient_mask(
    *,
    session_id: bytes,
    source_block_number: int,
    encoding_symbol_identifier: int,
    source_symbol_count: int,
    profile: FountainProfile = DMOFT_XF1,
) -> int:
    """Return the normative XF1 GF(2) coefficient row for one ESI."""

    if len(session_id) != 16:
        raise ValueError("session_id must be 16 bytes")
    if not 0 <= source_block_number <= 0xFFFF:
        raise ValueError("source block number must fit in 16 bits")
    if not 0 <= encoding_symbol_identifier <= _MAX_ENCODING_SYMBOL_IDENTIFIER:
        raise ValueError("encoding symbol identifier must fit in 32 bits")
    if not 1 <= source_symbol_count <= profile.maximum_source_symbols_per_block:
        raise ValueError("source symbol count is out of range")
    if source_symbol_count > _MAX_SOURCE_SYMBOLS:
        raise ValueError("source symbol count exceeds the XF1 bound")
    if encoding_symbol_identifier < source_symbol_count:
        return 1 << encoding_symbol_identifier

    neighbors = _repair_neighbors(
        session_id=session_id,
        source_block_number=source_block_number,
        encoding_symbol_identifier=encoding_symbol_identifier,
        source_symbol_count=source_symbol_count,
    )
    return sum(1 << index for index in neighbors)


@lru_cache(maxsize=_MAX_SOURCE_SYMBOLS)
def _degree_cdf(source_symbol_count: int) -> tuple[int, ...]:
    if not 1 <= source_symbol_count <= _MAX_SOURCE_SYMBOLS:
        raise ValueError("source symbol count is out of range")
    if source_symbol_count == 1:
        return (_FIXED_POINT_TOTAL,)

    with localcontext() as context:
        context.prec = _DECIMAL_PRECISION
        context.rounding = ROUND_HALF_EVEN
        k = Decimal(source_symbol_count)
        c = Decimal(1) / Decimal(10)
        delta = Decimal(1) / Decimal(20)
        r = c * (k / delta).ln() * k.sqrt()
        pivot = int((k / r).to_integral_value(rounding=ROUND_FLOOR))
        pivot = max(1, min(source_symbol_count, pivot))

        weights: list[Decimal] = []
        for degree in range(1, source_symbol_count + 1):
            decimal_degree = Decimal(degree)
            rho = (
                Decimal(1) / k
                if degree == 1
                else Decimal(1) / (decimal_degree * Decimal(degree - 1))
            )
            if degree < pivot:
                tau = r / (decimal_degree * k)
            elif degree == pivot:
                tau = r * (r / delta).ln() / k
            else:
                tau = Decimal(0)
            weights.append(rho + tau)

        normalization = Decimal(0)
        for weight in weights:
            normalization += weight

        cumulative = Decimal(0)
        boundaries: list[int] = []
        for index, weight in enumerate(weights):
            cumulative += weight
            if index == source_symbol_count - 1:
                boundary = _FIXED_POINT_TOTAL
            else:
                scaled = Decimal(_FIXED_POINT_TOTAL) * cumulative / normalization
                boundary = int(scaled.to_integral_value(rounding=ROUND_FLOOR))
            if boundaries and boundary <= boundaries[-1]:
                raise RuntimeError("XF1 degree CDF lost a degree bucket")
            boundaries.append(boundary)
        return tuple(boundaries)


def _repair_neighbors(
    *,
    session_id: bytes,
    source_block_number: int,
    encoding_symbol_identifier: int,
    source_symbol_count: int,
) -> tuple[int, ...]:
    seed = (
        _XF1_DOMAIN
        + session_id
        + source_block_number.to_bytes(2, "big")
        + source_symbol_count.to_bytes(2, "big")
        + encoding_symbol_identifier.to_bytes(4, "big")
    )
    random_stream = _Sha256Stream(seed)
    degree = bisect_right(_degree_cdf(source_symbol_count), random_stream.uint64()) + 1

    selected: set[int] = set()
    for candidate_maximum in range(source_symbol_count - degree, source_symbol_count):
        candidate = random_stream.randbelow(candidate_maximum + 1)
        selected.add(candidate_maximum if candidate in selected else candidate)
    return tuple(sorted(selected))


class _Sha256Stream:
    def __init__(self, seed: bytes) -> None:
        self.seed = seed
        self.counter = 0
        self._buffer = b""
        self._offset = 0

    def uint64(self) -> int:
        if self._offset == len(self._buffer):
            if self.counter > 0xFFFFFFFF:
                raise OverflowError("SHA-256 stream counter exhausted")
            self._buffer = hashlib.sha256(self.seed + self.counter.to_bytes(4, "big")).digest()
            self.counter += 1
            self._offset = 0
        value = int.from_bytes(self._buffer[self._offset : self._offset + 8], "big")
        self._offset += 8
        return value

    def randbelow(self, upper_bound: int) -> int:
        if not 1 <= upper_bound <= _FIXED_POINT_TOTAL:
            raise ValueError("upper bound must be in the range 1..2^64")
        if upper_bound == 1:
            return 0
        limit = _FIXED_POINT_TOTAL - (_FIXED_POINT_TOTAL % upper_bound)
        while True:
            candidate = self.uint64()
            if candidate < limit:
                return candidate % upper_bound


def _balanced_block_counts(total_symbols: int, source_block_count: int) -> tuple[int, ...]:
    if total_symbols <= 0:
        raise ValueError("total symbol count must be positive")
    if not 1 <= source_block_count <= total_symbols:
        raise ValueError("source block count must be in the range 1..total symbols")
    smaller_count, larger_block_count = divmod(total_symbols, source_block_count)
    return tuple(
        smaller_count + (1 if block_number < larger_block_count else 0)
        for block_number in range(source_block_count)
    )


def _ceil_div(dividend: int, divisor: int) -> int:
    return (dividend + divisor - 1) // divisor
