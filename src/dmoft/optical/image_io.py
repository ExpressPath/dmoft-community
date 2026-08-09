from __future__ import annotations

from collections.abc import Collection
from pathlib import Path
from typing import Final, Literal, cast

import cv2
import numpy as np
from numpy.typing import NDArray

from dmoft.protocol import DEFAULT_RESOURCE_LIMITS, ResourceLimits

Image = NDArray[np.uint8]
ImageFormat = Literal["jpeg", "png"]

PNG: Final[ImageFormat] = "png"
JPEG: Final[ImageFormat] = "jpeg"

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_JPEG_START_OF_IMAGE = b"\xff\xd8"
_JPEG_START_OF_FRAME_MARKERS = frozenset(
    {
        0xC0,
        0xC1,
        0xC2,
        0xC3,
        0xC5,
        0xC6,
        0xC7,
        0xC9,
        0xCA,
        0xCB,
        0xCD,
        0xCE,
        0xCF,
    }
)
_JPEG_STANDALONE_MARKERS = frozenset({0x01, *range(0xD0, 0xDA)})


def load_bounded_image(
    path: Path,
    *,
    allowed_formats: Collection[ImageFormat],
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    name: str = "image",
) -> Image:
    """Load a bounded PNG/JPEG after checking encoded and decoded dimensions.

    Dimensions are parsed from the encoded header before OpenCV is permitted to
    allocate the decoded raster. The decoded result is checked again so a codec
    discrepancy cannot cross the ndarray input boundary unnoticed.
    """

    formats = frozenset(allowed_formats)
    if not formats or not formats <= {PNG, JPEG}:
        raise ValueError("allowed image formats must contain PNG and/or JPEG")
    encoded = _read_bounded_image(path, limits=limits, name=name)
    image_format, width, height = inspect_encoded_image(encoded)
    if image_format not in formats:
        expected = "/".join(format_name.upper() for format_name in sorted(formats))
        raise ValueError(f"{name} must be encoded as {expected}")
    validate_image_dimensions(width, height, limits=limits, name=name)

    encoded_array = np.frombuffer(encoded, dtype=np.uint8)
    try:
        decoded = cv2.imdecode(
            encoded_array,
            cv2.IMREAD_COLOR | cv2.IMREAD_IGNORE_ORIENTATION,
        )
    except cv2.error as error:
        raise ValueError(f"could not decode {name}") from error
    if decoded is None:
        raise ValueError(f"could not decode {name}")
    image = validate_image_array(cast(Image, decoded), limits=limits, name=name)
    decoded_height, decoded_width = image.shape[:2]
    if (decoded_width, decoded_height) != (width, height):
        raise ValueError(f"decoded {name} dimensions disagree with its encoded header")
    return image


def inspect_encoded_image(encoded: bytes) -> tuple[ImageFormat, int, int]:
    """Return encoded format, width, and height without decoding pixel data."""

    if encoded.startswith(_PNG_SIGNATURE):
        return PNG, *_inspect_png_dimensions(encoded)
    if encoded.startswith(_JPEG_START_OF_IMAGE):
        return JPEG, *_inspect_jpeg_dimensions(encoded)
    raise ValueError("image is not a supported PNG or JPEG")


def validate_image_array(
    image: Image,
    *,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    name: str = "input image",
) -> Image:
    """Validate an untrusted ndarray before color conversion or copying."""

    if not isinstance(image, np.ndarray):
        raise ValueError(f"{name} must be a NumPy ndarray")
    if image.dtype != np.uint8:
        raise ValueError(f"{name} must use unsigned 8-bit channels")
    if image.ndim not in (2, 3):
        raise ValueError(f"{name} must be grayscale, BGR, or BGRA")
    height, width = (int(image.shape[0]), int(image.shape[1]))
    validate_image_dimensions(width, height, limits=limits, name=name)
    if image.ndim == 3 and image.shape[2] not in (3, 4):
        raise ValueError(f"{name} must be grayscale, BGR, or BGRA")

    if image.ndim == 2:
        try:
            return cast(Image, cv2.cvtColor(image, cv2.COLOR_GRAY2BGR))
        except cv2.error as error:
            raise ValueError(f"could not convert {name} to BGR") from error
    if image.shape[2] == 4:
        try:
            return cast(Image, cv2.cvtColor(image, cv2.COLOR_BGRA2BGR))
        except cv2.error as error:
            raise ValueError(f"could not convert {name} to BGR") from error
    return cast(Image, np.ascontiguousarray(image))


def validate_image_dimensions(
    width: int,
    height: int,
    *,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    name: str = "image",
) -> None:
    """Reject invalid raster dimensions using local allocation limits."""

    if type(width) is not int or type(height) is not int or width <= 0 or height <= 0:
        raise ValueError(f"{name} dimensions must be positive integers")
    if width > limits.maximum_image_dimension or height > limits.maximum_image_dimension:
        raise ValueError(
            f"{name} dimensions exceed {limits.maximum_image_dimension} pixels per side"
        )
    pixels = width * height
    if pixels > limits.maximum_image_pixels:
        raise ValueError(f"{name} exceeds {limits.maximum_image_pixels} pixels")


def _read_bounded_image(path: Path, *, limits: ResourceLimits, name: str) -> bytes:
    with path.open("rb") as input_file:
        encoded = input_file.read(limits.maximum_encoded_image_bytes + 1)
    if len(encoded) > limits.maximum_encoded_image_bytes:
        raise ValueError(f"{name} exceeds {limits.maximum_encoded_image_bytes} encoded bytes")
    if not encoded:
        raise ValueError(f"{name} is empty")
    return encoded


def _inspect_png_dimensions(encoded: bytes) -> tuple[int, int]:
    # A conforming PNG starts with a 13-byte IHDR chunk. Width and height are
    # its first eight data bytes, at offsets 16..24 from the file start.
    if len(encoded) < 24 or encoded[8:12] != b"\x00\x00\x00\r" or encoded[12:16] != b"IHDR":
        raise ValueError("PNG image has an invalid IHDR header")
    width = int.from_bytes(encoded[16:20], "big")
    height = int.from_bytes(encoded[20:24], "big")
    return width, height


def _inspect_jpeg_dimensions(encoded: bytes) -> tuple[int, int]:
    offset = 2
    while offset < len(encoded):
        if encoded[offset] != 0xFF:
            raise ValueError("JPEG image has invalid marker framing")
        while offset < len(encoded) and encoded[offset] == 0xFF:
            offset += 1
        if offset >= len(encoded):
            break
        marker = encoded[offset]
        offset += 1
        if marker == 0x00:
            raise ValueError("JPEG image contains an invalid stuffed marker")
        if marker in _JPEG_STANDALONE_MARKERS:
            continue
        if marker in (0xD9, 0xDA):
            break
        if offset + 2 > len(encoded):
            raise ValueError("JPEG image has a truncated segment length")
        segment_length = int.from_bytes(encoded[offset : offset + 2], "big")
        if segment_length < 2 or offset + segment_length > len(encoded):
            raise ValueError("JPEG image has an invalid segment length")
        if marker in _JPEG_START_OF_FRAME_MARKERS:
            if segment_length < 7:
                raise ValueError("JPEG image has a truncated start-of-frame segment")
            height = int.from_bytes(encoded[offset + 3 : offset + 5], "big")
            width = int.from_bytes(encoded[offset + 5 : offset + 7], "big")
            return width, height
        offset += segment_length
    raise ValueError("JPEG image has no supported start-of-frame segment")
