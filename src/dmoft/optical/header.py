from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

from dmoft.errors import FrameCapacityError, FrameHeaderError
from dmoft.optical.layout import DMOFT_C4_R1_STATIC_LAYOUT, StaticFrameLayout

PROTOCOL_MAGIC = b"DMOF"
PROTOCOL_MAJOR = 0
PROTOCOL_MINOR = 1
STATIC_FRAME_TYPE = 0
C4_R_PROFILE_CODE = 1
C4_R1_GEOMETRY_CODE = 1
HEADER_REPETITION = 3

_HEADER_PREFIX = struct.Struct(">4sBBBBBBHII")
_HEADER = struct.Struct(">4sBBBBBBHIII")


@dataclass(frozen=True, slots=True)
class StaticFrameHeader:
    payload_length: int
    payload_crc32: int
    flags: int = 0

    @classmethod
    def for_payload(
        cls,
        payload: bytes,
        *,
        layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
    ) -> StaticFrameHeader:
        if len(payload) > layout.payload_capacity_bytes:
            raise FrameCapacityError(
                f"payload is {len(payload)} bytes; static-frame capacity is "
                f"{layout.payload_capacity_bytes} bytes"
            )
        return cls(payload_length=len(payload), payload_crc32=zlib.crc32(payload) & 0xFFFFFFFF)

    def to_bytes(self) -> bytes:
        if self.payload_length < 0:
            raise ValueError("payload length cannot be negative")
        if not 0 <= self.payload_crc32 <= 0xFFFFFFFF:
            raise ValueError("payload CRC32 must fit in an unsigned 32-bit integer")
        if self.flags != 0:
            raise ValueError("unsupported static-header flags are set")

        prefix = _HEADER_PREFIX.pack(
            PROTOCOL_MAGIC,
            PROTOCOL_MAJOR,
            PROTOCOL_MINOR,
            STATIC_FRAME_TYPE,
            C4_R_PROFILE_CODE,
            C4_R1_GEOMETRY_CODE,
            self.flags,
            0,
            self.payload_length,
            self.payload_crc32,
        )
        header_crc32 = zlib.crc32(prefix) & 0xFFFFFFFF
        return prefix + struct.pack(">I", header_crc32)

    @classmethod
    def from_bytes(
        cls,
        encoded: bytes,
        *,
        layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
    ) -> StaticFrameHeader:
        if len(encoded) != _HEADER.size:
            raise FrameHeaderError(f"header must be exactly {_HEADER.size} bytes")

        (
            magic,
            major,
            minor,
            frame_type,
            color_profile,
            geometry_profile,
            flags,
            reserved,
            payload_length,
            payload_crc32,
            observed_header_crc32,
        ) = _HEADER.unpack(encoded)
        expected_header_crc32 = zlib.crc32(encoded[:-4]) & 0xFFFFFFFF

        if magic != PROTOCOL_MAGIC:
            raise FrameHeaderError("protocol magic does not match")
        if (major, minor) != (PROTOCOL_MAJOR, PROTOCOL_MINOR):
            raise FrameHeaderError(f"unsupported protocol version {major}.{minor}")
        if frame_type != STATIC_FRAME_TYPE:
            raise FrameHeaderError("frame is not a static Phase 1 frame")
        if color_profile != C4_R_PROFILE_CODE or geometry_profile != C4_R1_GEOMETRY_CODE:
            raise FrameHeaderError("unsupported optical profile identifiers")
        if reserved != 0:
            raise FrameHeaderError("reserved header bits are non-zero")
        if flags != 0:
            raise FrameHeaderError("unsupported static-header flags are set")
        if observed_header_crc32 != expected_header_crc32:
            raise FrameHeaderError("header CRC32 does not match")
        if payload_length > layout.payload_capacity_bytes:
            raise FrameHeaderError("declared payload length exceeds frame capacity")
        return cls(payload_length=payload_length, payload_crc32=payload_crc32, flags=flags)


def encode_repeated_header_bits(header: StaticFrameHeader) -> tuple[int, ...]:
    raw_bits = _bytes_to_bits(header.to_bytes())
    encoded = raw_bits * HEADER_REPETITION
    if len(encoded) > DMOFT_C4_R1_STATIC_LAYOUT.header_block_capacity:
        raise AssertionError("encoded header exceeds the frozen header region")
    return encoded


def decode_repeated_header_bits(encoded_bits: tuple[int, ...]) -> StaticFrameHeader:
    raw_bit_count = _HEADER.size * 8
    required_bits = raw_bit_count * HEADER_REPETITION
    if len(encoded_bits) < required_bits:
        raise FrameHeaderError(f"encoded header needs at least {required_bits} bits")
    if any(bit not in (0, 1) for bit in encoded_bits[:required_bits]):
        raise FrameHeaderError("encoded header contains a non-binary value")

    decoded = []
    for bit_index in range(raw_bit_count):
        votes = sum(
            encoded_bits[bit_index + (copy_index * raw_bit_count)]
            for copy_index in range(HEADER_REPETITION)
        )
        decoded.append(1 if votes >= 2 else 0)
    return StaticFrameHeader.from_bytes(_bits_to_bytes(decoded))


def header_encoded_bit_count() -> int:
    return _HEADER.size * 8 * HEADER_REPETITION


def _bytes_to_bits(value: bytes) -> tuple[int, ...]:
    return tuple((byte >> shift) & 1 for byte in value for shift in range(7, -1, -1))


def _bits_to_bytes(bits: list[int]) -> bytes:
    if len(bits) % 8:
        raise ValueError("bit count must be divisible by eight")
    output = bytearray()
    for offset in range(0, len(bits), 8):
        value = 0
        for bit in bits[offset : offset + 8]:
            value = (value << 1) | bit
        output.append(value)
    return bytes(output)
