from dataclasses import replace
from pathlib import Path

import cv2
import numpy as np
import pytest

from dmoft.optical import JPEG, PNG, image_io, load_bounded_image
from dmoft.optical.static_frame import decode_static_frame, render_static_frame
from dmoft.protocol import DEFAULT_RESOURCE_LIMITS


@pytest.mark.parametrize(
    ("extension", "image_format"),
    [(".png", PNG), (".jpg", JPEG)],
)
def test_bounded_loader_accepts_normal_png_and_jpeg(
    tmp_path: Path,
    extension: str,
    image_format: str,
) -> None:
    path = tmp_path / f"capture{extension}"
    source = np.full((31, 47, 3), (20, 80, 140), dtype=np.uint8)
    encoded, contents = cv2.imencode(extension, source)
    assert encoded
    path.write_bytes(contents.tobytes())

    decoded = load_bounded_image(
        path,
        allowed_formats=(PNG, JPEG),
        name="test capture",
    )

    assert decoded.shape == source.shape
    assert image_io.inspect_encoded_image(path.read_bytes()) == (image_format, 47, 31)


def test_bounded_loader_rejects_encoded_byte_overflow(tmp_path: Path) -> None:
    path = tmp_path / "oversized.png"
    path.write_bytes(bytes(65))
    limits = replace(DEFAULT_RESOURCE_LIMITS, maximum_encoded_image_bytes=64)

    with pytest.raises(ValueError, match="exceeds 64 encoded bytes"):
        load_bounded_image(path, allowed_formats=(PNG,), limits=limits)


def test_bounded_loader_rejects_giant_png_header_before_decode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "giant.png"
    path.write_bytes(
        b"\x89PNG\r\n\x1a\n"
        + (13).to_bytes(4, "big")
        + b"IHDR"
        + (50_000).to_bytes(4, "big")
        + (50_000).to_bytes(4, "big")
    )

    def fail_decode(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("OpenCV must not decode an oversized header")

    monkeypatch.setattr(image_io.cv2, "imdecode", fail_decode)
    with pytest.raises(ValueError, match="dimensions exceed"):
        load_bounded_image(path, allowed_formats=(PNG,))


def test_bounded_loader_enforces_content_format_not_suffix(tmp_path: Path) -> None:
    path = tmp_path / "frame.png"
    source = np.zeros((16, 16, 3), dtype=np.uint8)
    encoded, contents = cv2.imencode(".jpg", source)
    assert encoded
    path.write_bytes(contents.tobytes())

    with pytest.raises(ValueError, match="encoded as PNG"):
        load_bounded_image(path, allowed_formats=(PNG,))


def test_ndarray_limits_are_checked_before_optical_processing() -> None:
    limits = replace(
        DEFAULT_RESOURCE_LIMITS,
        maximum_image_dimension=32,
        maximum_image_pixels=1024,
    )
    untrusted_view = np.broadcast_to(
        np.zeros((1, 1, 3), dtype=np.uint8),
        (33, 33, 3),
    )

    with pytest.raises(ValueError, match="dimensions exceed"):
        decode_static_frame(untrusted_view, limits=limits)


def test_render_limits_are_checked_before_static_allocation() -> None:
    limits = replace(
        DEFAULT_RESOURCE_LIMITS,
        maximum_image_dimension=1000,
        maximum_image_pixels=1_000_000,
    )

    with pytest.raises(ValueError, match="dimensions exceed"):
        render_static_frame(b"bounded", limits=limits)
