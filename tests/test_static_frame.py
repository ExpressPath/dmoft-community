import cv2
import numpy as np
import pytest

from dmoft.errors import (
    FrameCapacityError,
    FrameHeaderError,
    FrameNotDetectedError,
    PayloadIntegrityError,
    UncorrectableFrameError,
)
from dmoft.optical import decode_static_frame, render_static_frame
from dmoft.optical.layout import DMOFT_C4_R1_STATIC_LAYOUT
from dmoft.optical.static_frame import _color_core_size
from dmoft.protocol import DMOFT_C4_R1


@pytest.mark.parametrize("rotation", range(4))
def test_static_frame_round_trip_at_every_rotation(rotation: int) -> None:
    payload = bytes(range(256)) * 4
    rendered = render_static_frame(payload, pixels_per_module=8)
    camera_image = np.ascontiguousarray(np.rot90(rendered, rotation))

    decoded = decode_static_frame(camera_image)

    assert decoded.payload == payload
    assert decoded.statistics.finder_score == 1.0
    assert decoded.statistics.erasure_count == 0


def test_static_frame_round_trip_after_perspective_transform() -> None:
    payload = b"perspective test" * 80
    rendered = render_static_frame(payload, pixels_per_module=8)
    height, width = rendered.shape[:2]
    source = np.float32([[0, 0], [width - 1, 0], [width - 1, height - 1], [0, height - 1]])
    destination = np.float32([[100, 70], [1040, 35], [1080, 1060], [45, 1010]])
    transform = cv2.getPerspectiveTransform(source, destination)
    camera_image = cv2.warpPerspective(
        rendered,
        transform,
        (1120, 1100),
        borderValue=(255, 255, 255),
    )

    decoded = decode_static_frame(camera_image)

    assert decoded.payload == payload
    assert decoded.statistics.minimum_symbol_confidence > 2.0


@pytest.mark.parametrize("degradation", ["blur", "downscale", "color-gradient", "noise"])
def test_static_frame_round_trip_under_synthetic_degradation(degradation: str) -> None:
    payload = b"synthetic optical channel" * 32
    rendered = render_static_frame(payload, pixels_per_module=8)
    if degradation == "blur":
        camera_image = cv2.GaussianBlur(rendered, (5, 5), 1.1)
    elif degradation == "downscale":
        camera_image = cv2.resize(rendered, None, fx=0.5, fy=0.5, interpolation=cv2.INTER_AREA)
    elif degradation == "color-gradient":
        horizontal_gain = np.linspace(0.72, 1.08, rendered.shape[1], dtype=np.float32)[
            None, :, None
        ]
        channel_gain = np.array([0.82, 1.05, 0.92], dtype=np.float32)[None, None, :]
        camera_image = np.clip(
            (rendered.astype(np.float32) * horizontal_gain * channel_gain) + 12,
            0,
            255,
        ).astype(np.uint8)
    else:
        noise = np.random.default_rng(1234).normal(0, 5, rendered.shape)
        camera_image = np.clip(rendered.astype(np.float64) + noise, 0, 255).astype(np.uint8)

    assert decode_static_frame(camera_image).payload == payload


def test_full_capacity_round_trip() -> None:
    capacity = DMOFT_C4_R1_STATIC_LAYOUT.payload_capacity_bytes
    payload = bytes((index * 17) % 256 for index in range(capacity))

    decoded = decode_static_frame(render_static_frame(payload, pixels_per_module=8))

    assert decoded.payload == payload
    assert decoded.statistics.payload_symbol_count == DMOFT_C4_R1_STATIC_LAYOUT.data_symbol_capacity


def test_frame_rendering_is_deterministic() -> None:
    first = render_static_frame(b"deterministic", pixels_per_module=8)
    second = render_static_frame(b"deterministic", pixels_per_module=8)

    assert np.array_equal(first, second)


def test_supported_raster_scales_have_symmetric_guard_pixels() -> None:
    for pixels_per_module in range(8, 25):
        core = _color_core_size(pixels_per_module)
        guard = pixels_per_module - core
        assert guard >= 2
        assert guard % 2 == 0


def test_render_rejects_oversized_payload_and_tiny_modules() -> None:
    capacity = DMOFT_C4_R1_STATIC_LAYOUT.payload_capacity_bytes
    with pytest.raises(FrameCapacityError):
        render_static_frame(bytes(capacity + 1))
    with pytest.raises(ValueError, match="at least"):
        render_static_frame(b"x", pixels_per_module=7)


def test_reader_rejects_an_ambiguous_payload_cell() -> None:
    ppm = 8
    rendered = render_static_frame(b"\x00", pixels_per_module=ppm)
    x, y = next(DMOFT_C4_R1_STATIC_LAYOUT.iter_tile_data_cells(0, 0))
    midpoint_rgb = np.mean(
        np.array(DMOFT_C4_R1.colors.palette_rgb[1:3], dtype=np.float64),
        axis=0,
    ).astype(np.uint8)
    _replace_color_core(rendered, x, y, midpoint_rgb, ppm)

    with pytest.raises(UncorrectableFrameError, match="erasures"):
        decode_static_frame(rendered)


def test_reader_rejects_silent_symbol_substitution_via_crc() -> None:
    ppm = 8
    rendered = render_static_frame(b"\x00", pixels_per_module=ppm)
    x, y = next(DMOFT_C4_R1_STATIC_LAYOUT.iter_tile_data_cells(0, 0))
    replacement_rgb = np.array(DMOFT_C4_R1.colors.palette_rgb[1], dtype=np.uint8)
    _replace_color_core(rendered, x, y, replacement_rgb, ppm)

    with pytest.raises(PayloadIntegrityError, match="CRC32"):
        decode_static_frame(rendered)


def test_reader_rejects_missing_border_and_invalid_header() -> None:
    with pytest.raises(FrameNotDetectedError):
        decode_static_frame(np.full((500, 500, 3), 255, dtype=np.uint8))

    rendered = render_static_frame(b"header", pixels_per_module=8)
    layout = DMOFT_C4_R1_STATIC_LAYOUT
    raw_bit_count = 24 * 8
    header_blocks = list(layout.iter_header_blocks())
    for block_index in (0, raw_bit_count):
        x, y = header_blocks[block_index]
        _replace_header_block(rendered, x, y, 0, 8)

    with pytest.raises(FrameHeaderError):
        decode_static_frame(rendered)


def test_reader_ignores_a_larger_quadrilateral_distractor() -> None:
    payload = b"candidate selection"
    rendered = render_static_frame(payload, pixels_per_module=8)
    rendered = cv2.resize(rendered, None, fx=0.5, fy=0.5, interpolation=cv2.INTER_AREA)
    camera_image = np.full((1200, 2200, 3), 255, dtype=np.uint8)
    camera_image[120:1080, 20:980] = rendered
    cv2.rectangle(camera_image, (1050, 60), (2150, 1140), (0, 0, 0), thickness=-1)

    decoded = decode_static_frame(camera_image)

    assert decoded.payload == payload


def _replace_color_core(
    image: np.ndarray,
    active_x: int,
    active_y: int,
    rgb: np.ndarray,
    ppm: int,
) -> None:
    layout = DMOFT_C4_R1_STATIC_LAYOUT
    module_x = (layout.quiet_zone_modules + active_x) * ppm
    module_y = (layout.quiet_zone_modules + active_y) * ppm
    core_pixels = round(ppm * DMOFT_C4_R1.geometry.colored_core_ratio)
    inset = (ppm - core_pixels) // 2
    image[
        module_y + inset : module_y + inset + core_pixels,
        module_x + inset : module_x + inset + core_pixels,
    ] = rgb[::-1]


def _replace_header_block(
    image: np.ndarray,
    active_x: int,
    active_y: int,
    value: int,
    ppm: int,
) -> None:
    layout = DMOFT_C4_R1_STATIC_LAYOUT
    x = (layout.quiet_zone_modules + active_x) * ppm
    y = (layout.quiet_zone_modules + active_y) * ppm
    block_pixels = layout.header_bit_size_modules * ppm
    image[y : y + block_pixels, x : x + block_pixels] = value
