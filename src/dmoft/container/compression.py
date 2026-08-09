from __future__ import annotations

from dataclasses import dataclass

import zstandard

from dmoft.errors import ContainerError
from dmoft.protocol import CompressionId

COMPRESSION_HEADER_ALLOWANCE = 16
MINIMUM_ZSTD_LEVEL = 1
MAXIMUM_ZSTD_LEVEL = 19


@dataclass(frozen=True, slots=True)
class CompressionResult:
    payload: bytes
    algorithm: CompressionId


def compress_if_beneficial(
    data: bytes,
    *,
    zstd_allowed: bool,
    level: int = 3,
) -> CompressionResult:
    if type(data) is not bytes:
        raise TypeError("compression input must be bytes")
    if type(zstd_allowed) is not bool:
        raise TypeError("zstd_allowed must be boolean")
    if type(level) is not int or not MINIMUM_ZSTD_LEVEL <= level <= MAXIMUM_ZSTD_LEVEL:
        raise ValueError("ZSTD level must be an integer in the range 1..19")
    if not zstd_allowed or not data:
        return CompressionResult(data, CompressionId.NONE)
    compressed = zstandard.ZstdCompressor(level=level).compress(data)
    if len(compressed) + COMPRESSION_HEADER_ALLOWANCE < len(data):
        return CompressionResult(compressed, CompressionId.ZSTD)
    return CompressionResult(data, CompressionId.NONE)


def decompress_bounded(
    payload: bytes,
    *,
    algorithm: CompressionId,
    expected_size: int,
    maximum_size: int,
    maximum_ratio: int,
) -> bytes:
    if type(payload) is not bytes:
        raise TypeError("compressed payload must be bytes")
    if type(algorithm) is not CompressionId:
        raise ContainerError("unsupported compression algorithm")
    if any(type(value) is not int for value in (expected_size, maximum_size, maximum_ratio)):
        raise ValueError("decompression limits must be integers")
    if expected_size < 0 or maximum_size <= 0 or maximum_ratio <= 0:
        raise ValueError("decompression limits are invalid")
    if expected_size > maximum_size:
        raise ContainerError("manifest original size exceeds decompression limit")
    if expected_size > max(1, len(payload)) * maximum_ratio:
        raise ContainerError("declared decompression ratio exceeds configured limit")
    if algorithm == CompressionId.NONE:
        if len(payload) != expected_size:
            raise ContainerError("uncompressed payload size does not match manifest")
        return bytes(payload)
    if algorithm != CompressionId.ZSTD:
        raise ContainerError("unsupported compression algorithm")
    if expected_size == 0:
        raise ContainerError("empty payloads must use uncompressed encoding")

    try:
        frame_parameters = zstandard.get_frame_parameters(payload)
        if frame_parameters.content_size != expected_size:
            raise ContainerError("ZSTD frame content size does not match manifest")
        if frame_parameters.window_size > maximum_size:
            raise ContainerError("ZSTD frame window exceeds decompression limit")
        output = zstandard.ZstdDecompressor().decompress(
            payload,
            max_output_size=expected_size,
            read_across_frames=False,
            allow_extra_data=False,
        )
    except zstandard.ZstdError as error:
        raise ContainerError("ZSTD payload is malformed") from error
    if len(output) != expected_size:
        raise ContainerError("decompressed payload size does not match manifest")
    return output
