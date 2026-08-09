import struct
import zlib

import pytest

from dmoft.errors import FrameCapacityError, FrameHeaderError
from dmoft.optical.header import (
    StaticFrameHeader,
    decode_repeated_header_bits,
    encode_repeated_header_bits,
    header_encoded_bit_count,
)
from dmoft.optical.layout import DMOFT_C4_R1_STATIC_LAYOUT


def test_header_round_trip_and_single_copy_recovery() -> None:
    header = StaticFrameHeader.for_payload(b"header-test")
    encoded = list(encode_repeated_header_bits(header))
    raw_bit_count = header_encoded_bit_count() // 3

    for index in range(raw_bit_count):
        encoded[index] ^= 1

    assert decode_repeated_header_bits(tuple(encoded)) == header


def test_header_rejects_two_damaged_copies() -> None:
    header = StaticFrameHeader.for_payload(b"header-test")
    encoded = list(encode_repeated_header_bits(header))
    raw_bit_count = header_encoded_bit_count() // 3
    encoded[0] ^= 1
    encoded[raw_bit_count] ^= 1

    with pytest.raises(FrameHeaderError, match="magic"):
        decode_repeated_header_bits(tuple(encoded))


def test_header_rejects_oversized_payload() -> None:
    capacity = DMOFT_C4_R1_STATIC_LAYOUT.payload_capacity_bytes

    with pytest.raises(FrameCapacityError, match="capacity"):
        StaticFrameHeader.for_payload(bytes(capacity + 1))


def test_header_field_validation() -> None:
    with pytest.raises(ValueError, match="negative"):
        StaticFrameHeader(-1, 0).to_bytes()
    with pytest.raises(ValueError, match="CRC32"):
        StaticFrameHeader(0, -1).to_bytes()
    with pytest.raises(ValueError, match="flags"):
        StaticFrameHeader(0, 0, 256).to_bytes()
    with pytest.raises(FrameHeaderError, match="exactly"):
        StaticFrameHeader.from_bytes(b"short")


def test_header_rejects_undefined_nonzero_flags() -> None:
    encoded = bytearray(StaticFrameHeader.for_payload(b"").to_bytes())
    encoded[9] = 1
    encoded[-4:] = struct.pack(">I", zlib.crc32(encoded[:-4]) & 0xFFFFFFFF)

    with pytest.raises(FrameHeaderError, match="flags"):
        StaticFrameHeader.from_bytes(bytes(encoded))
