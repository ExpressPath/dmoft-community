from dataclasses import replace

import pytest

from dmoft.protocol import DMOFT_C4_R1, ColorProfile, ColorProfileId, GeometryProfile


def test_mvp_profile_matches_protocol_starting_values() -> None:
    profile = DMOFT_C4_R1

    assert profile.name == "DMOFT-C4-R1"
    assert profile.colors.states_per_cell == 4
    assert profile.colors.bits_per_cell == 2
    assert profile.geometry.colored_core_ratio == 0.75
    assert profile.inner_fec.header_redundancy == 0.40
    assert profile.inner_fec.payload_redundancy == 0.20
    assert profile.chunk_size_bytes == 64 * 1024


def test_geometry_rejects_out_of_range_core_ratio() -> None:
    with pytest.raises(ValueError, match="colored core ratio"):
        GeometryProfile(
            finder_count=3,
            tile_width_cells=8,
            tile_height_cells=8,
            pilot_cells_per_tile=4,
            colored_core_ratio=0.95,
        )


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("finder_count", 2, "finder"),
        ("tile_width_cells", 0, "dimensions"),
        ("pilot_cells_per_tile", 64, "pilot"),
    ],
)
def test_geometry_validation(field: str, value: int, message: str) -> None:
    values = {
        "finder_count": 3,
        "tile_width_cells": 8,
        "tile_height_cells": 8,
        "pilot_cells_per_tile": 4,
        "colored_core_ratio": 0.75,
    }
    values[field] = value
    with pytest.raises(ValueError, match=message):
        GeometryProfile(**values)  # type: ignore[arg-type]


def test_color_profile_validation() -> None:
    with pytest.raises(ValueError, match="power of two"):
        ColorProfile(ColorProfileId.C4_R, ((0, 0, 0), (1, 1, 1), (2, 2, 2)), 1.0)
    with pytest.raises(ValueError, match="unique"):
        ColorProfile(ColorProfileId.C4_R, ((0, 0, 0), (0, 0, 0)), 1.0)
    with pytest.raises(ValueError, match="RGB"):
        ColorProfile(ColorProfileId.C4_R, ((0, 0, 0), (256, 0, 0)), 1.0)
    with pytest.raises(ValueError, match="threshold"):
        ColorProfile(ColorProfileId.C4_R, ((0, 0, 0), (255, 255, 255)), -1.0)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"name": ""}, "name"),
        ({"frame_rate": 0}, "frame rate"),
        ({"chunk_size_bytes": 0}, "chunk size"),
        ({"outer_repair_overhead": 1.0}, "outer repair"),
    ],
)
def test_optical_profile_validation(change: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        replace(DMOFT_C4_R1, **change)  # type: ignore[arg-type]
