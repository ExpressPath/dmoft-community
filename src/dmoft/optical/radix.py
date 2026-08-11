"""Bounded arbitrary-radix mapping for experimental optical palettes."""

from __future__ import annotations

import math
from collections.abc import Iterable, Sequence
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RadixBlockProfile:
    """Describe a bounded byte block encoded as fixed-length base-M digits."""

    radix: int
    block_bytes: int = 16

    def __post_init__(self) -> None:
        if type(self.radix) is not int or not 2 <= self.radix <= 16:
            raise ValueError("radix must be an integer in 2..16")
        if type(self.block_bytes) is not int or not 1 <= self.block_bytes <= 64:
            raise ValueError("block_bytes must be an integer in 1..64")

    def digits_for_bytes(self, byte_count: int) -> int:
        """Return the minimum fixed digit count that represents all byte strings."""

        if type(byte_count) is not int or not 0 <= byte_count <= self.block_bytes:
            raise ValueError("byte_count must be an integer in 0..block_bytes")
        if byte_count == 0:
            return 0
        target = 1 << (8 * byte_count)
        capacity = 1
        digits = 0
        while capacity < target:
            capacity *= self.radix
            digits += 1
        return digits

    @property
    def full_block_digits(self) -> int:
        return self.digits_for_bytes(self.block_bytes)

    @property
    def packing_efficiency(self) -> float:
        """Useful binary bits divided by base-M digit capacity for a full block."""

        return (8 * self.block_bytes) / (self.full_block_digits * math.log2(self.radix))


def encode_bytes_to_radix_symbols(data: bytes, profile: RadixBlockProfile) -> list[int]:
    """Encode bytes as canonical fixed-length base-M blocks, most-significant digit first."""

    symbols: list[int] = []
    for offset in range(0, len(data), profile.block_bytes):
        block = data[offset : offset + profile.block_bytes]
        digit_count = profile.digits_for_bytes(len(block))
        value = int.from_bytes(block, "big")
        encoded = [0] * digit_count
        for index in range(digit_count - 1, -1, -1):
            value, encoded[index] = divmod(value, profile.radix)
        if value:
            raise AssertionError("radix digit count is too small")
        symbols.extend(encoded)
    return symbols


def decode_radix_symbols_to_bytes(
    symbols: Sequence[int],
    *,
    expected_length: int,
    profile: RadixBlockProfile,
) -> bytes:
    """Decode canonical base-M blocks and reject truncated, extra, or out-of-range inputs."""

    if type(expected_length) is not int or expected_length < 0:
        raise ValueError("expected_length must be a non-negative integer")
    output = bytearray()
    symbol_offset = 0
    remaining_bytes = expected_length
    while remaining_bytes:
        block_bytes = min(profile.block_bytes, remaining_bytes)
        digit_count = profile.digits_for_bytes(block_bytes)
        block_symbols = symbols[symbol_offset : symbol_offset + digit_count]
        if len(block_symbols) != digit_count:
            raise ValueError("not enough radix symbols for expected byte length")
        value = 0
        for symbol in block_symbols:
            if type(symbol) is not int or not 0 <= symbol < profile.radix:
                raise ValueError(f"symbol {symbol!r} is outside radix {profile.radix}")
            value = (value * profile.radix) + symbol
        if value >= 1 << (8 * block_bytes):
            raise ValueError("non-canonical radix block")
        output.extend(value.to_bytes(block_bytes, "big"))
        symbol_offset += digit_count
        remaining_bytes -= block_bytes
    if symbol_offset != len(symbols):
        raise ValueError("extra radix symbols after expected byte length")
    return bytes(output)


def erased_radix_symbols_to_byte_positions(
    erased_symbol_positions: Iterable[int],
    *,
    expected_length: int,
    profile: RadixBlockProfile,
) -> tuple[int, ...]:
    """Expand digit erasures to complete bounded byte blocks for erasure-aware FEC."""

    if type(expected_length) is not int or expected_length < 0:
        raise ValueError("expected_length must be a non-negative integer")
    erased = set(erased_symbol_positions)
    if any(type(position) is not int or position < 0 for position in erased):
        raise ValueError("erased symbol positions must be non-negative integers")

    byte_positions: list[int] = []
    symbol_offset = 0
    byte_offset = 0
    remaining_bytes = expected_length
    while remaining_bytes:
        block_bytes = min(profile.block_bytes, remaining_bytes)
        digit_count = profile.digits_for_bytes(block_bytes)
        block_symbol_positions = range(symbol_offset, symbol_offset + digit_count)
        if any(position in erased for position in block_symbol_positions):
            byte_positions.extend(range(byte_offset, byte_offset + block_bytes))
        symbol_offset += digit_count
        byte_offset += block_bytes
        remaining_bytes -= block_bytes
    if any(position >= symbol_offset for position in erased):
        raise ValueError("erased symbol position is outside encoded data")
    return tuple(byte_positions)
