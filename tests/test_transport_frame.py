from dataclasses import replace

import cv2
import numpy as np
import pytest

from dmoft.optical.layout import DMOFT_C4_R1_STATIC_LAYOUT
from dmoft.optical.transport_frame import (
    _erased_byte_positions,
    decode_transport_frame,
    render_transport_frame,
)
from dmoft.optical.transport_header import TransportFrameHeader
from dmoft.protocol import (
    DEFAULT_RESOURCE_LIMITS,
    DMOFT_BW_D,
    DMOFT_C4_R1,
    DMOFT_C8_F,
    ColorProfileCode,
    FrameType,
    TransferMode,
)


def _make_frame(
    payload: bytes,
    *,
    pixels_per_module: int = 8,
    color_profile: ColorProfileCode = ColorProfileCode.C4_R,
) -> tuple[np.ndarray, object]:
    header = TransportFrameHeader.for_payload(
        payload,
        frame_type=FrameType.SYSTEMATIC,
        transfer_mode=TransferMode.HYBRID,
        session_id=bytes(range(16)),
        frame_sequence_number=3,
        source_block_number=0,
        encoding_symbol_identifier=0,
        payload_symbol_count=len(payload) // 512,
        symbol_size=512,
        source_block_count=1,
        object_length=900,
        color_profile=color_profile,
    )
    return render_transport_frame(payload, header, pixels_per_module=pixels_per_module), header


def test_transport_frame_round_trip_at_every_rotation() -> None:
    payload = bytes(range(256)) * 4
    rendered, header = _make_frame(payload)

    for rotation in range(4):
        decoded = decode_transport_frame(np.ascontiguousarray(np.rot90(rendered, rotation)))
        assert decoded.payload == payload
        assert decoded.header == header
        assert decoded.statistics.corrected_byte_count == 0


@pytest.mark.parametrize(
    "color_profile",
    [ColorProfileCode.C8_F, ColorProfileCode.BW_D],
)
def test_experimental_modulation_profile_round_trip(color_profile: ColorProfileCode) -> None:
    payload = bytes((index * 37) & 0xFF for index in range(512))
    rendered, header = _make_frame(payload, color_profile=color_profile)

    decoded = decode_transport_frame(rendered)

    assert decoded.payload == payload
    assert decoded.header == header
    assert decoded.statistics.optical.erasure_count == 0


def test_c8_erasure_mapping_marks_every_intersecting_byte() -> None:
    assert _erased_byte_positions({0, 2, 5}, bits_per_symbol=3, encoded_length=4) == {
        0,
        1,
        2,
    }


def test_profile_capacities_include_pilot_and_bit_width_costs() -> None:
    layout = DMOFT_C4_R1_STATIC_LAYOUT
    assert (
        layout.payload_capacity_bytes_for(
            bits_per_symbol=DMOFT_C8_F.colors.bits_per_cell,
            pilot_offsets=DMOFT_C8_F.tile_pilot_offsets,
        )
        > layout.payload_capacity_bytes
    )
    assert (
        layout.payload_capacity_bytes_for(
            bits_per_symbol=DMOFT_BW_D.colors.bits_per_cell,
            pilot_offsets=DMOFT_BW_D.tile_pilot_offsets,
        )
        < layout.payload_capacity_bytes
    )


def test_transport_frame_survives_known_color_erasures() -> None:
    payload = bytes((index * 19) & 0xFF for index in range(1024))
    ppm = 8
    rendered, _ = _make_frame(payload, pixels_per_module=ppm)
    midpoint = np.mean(
        np.asarray(DMOFT_C4_R1.colors.palette_rgb[1:3], dtype=np.float64), axis=0
    ).astype(np.uint8)
    coordinates = _ordered_data_coordinates()
    for byte_index in range(30):
        x, y = coordinates[byte_index * 4]
        _replace_color_core(rendered, x, y, midpoint, ppm)
    # Multiple erased cells in one packed C4 byte must map to one RS erasure.
    for byte_index in range(10):
        x, y = coordinates[(byte_index * 4) + 1]
        _replace_color_core(rendered, x, y, midpoint, ppm)

    decoded = decode_transport_frame(rendered)

    assert decoded.payload == payload
    assert decoded.statistics.optical.erasure_count == 40
    assert decoded.statistics.erased_byte_count == 30
    assert decoded.statistics.corrected_byte_count >= 30


def test_transport_frame_round_trip_after_perspective_transform() -> None:
    payload = bytes(512)
    rendered, _ = _make_frame(payload)
    height, width = rendered.shape[:2]
    source = np.float32([[0, 0], [width - 1, 0], [width - 1, height - 1], [0, height - 1]])
    destination = np.float32([[80, 55], [1010, 25], [1050, 1030], [35, 990]])
    transform = cv2.getPerspectiveTransform(source, destination)
    camera_image = cv2.warpPerspective(
        rendered,
        transform,
        (1090, 1070),
        borderValue=(255, 255, 255),
    )

    assert decode_transport_frame(camera_image).payload == payload


def test_transport_render_and_decode_apply_image_limits() -> None:
    rendered, header = _make_frame(bytes(512))
    limits = replace(
        DEFAULT_RESOURCE_LIMITS,
        maximum_image_dimension=1000,
        maximum_image_pixels=1_000_000,
    )

    with pytest.raises(ValueError, match="dimensions exceed"):
        render_transport_frame(bytes(512), header, limits=limits)
    with pytest.raises(ValueError, match="dimensions exceed"):
        decode_transport_frame(rendered, limits=limits)


def _ordered_data_coordinates() -> list[tuple[int, int]]:
    layout = DMOFT_C4_R1_STATIC_LAYOUT
    return [
        coordinate
        for tile_column, tile_row in layout.iter_tiles()
        for coordinate in layout.iter_tile_data_cells(tile_column, tile_row)
    ]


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
