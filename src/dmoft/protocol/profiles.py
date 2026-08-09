from dmoft.protocol.constants import ColorProfileCode
from dmoft.protocol.models import (
    ColorProfile,
    ColorProfileId,
    GeometryProfile,
    InnerFecProfile,
    OpticalProfile,
)

# Initial colors are deliberately high-separation display primaries. They are
# calibration references, never fixed camera-side decision constants.
DMOFT_C4_R1 = OpticalProfile(
    name="DMOFT-C4-R1",
    profile_version="0.1",
    geometry=GeometryProfile(
        finder_count=3,
        tile_width_cells=8,
        tile_height_cells=8,
        pilot_cells_per_tile=4,
        colored_core_ratio=0.75,
    ),
    colors=ColorProfile(
        profile_id=ColorProfileId.C4_R,
        palette_rgb=(
            (220, 35, 45),
            (25, 165, 75),
            (35, 85, 215),
            (235, 195, 30),
        ),
        erasure_threshold=2.0,
        guard_rgb=(255, 255, 255),
    ),
    inner_fec=InnerFecProfile(
        header_redundancy=0.40,
        payload_redundancy=0.20,
    ),
    frame_rate=10,
    chunk_size_bytes=64 * 1024,
    outer_repair_overhead=0.20,
    tile_pilot_offsets=((0, 0, 0), (7, 0, 1), (0, 7, 2), (7, 7, 3)),
)

# Experimental palettes are display-side reference stimuli. Camera-side
# classification always uses the observed calibration models.
DMOFT_C8_F = OpticalProfile(
    name="DMOFT-C8-F0",
    profile_version="0.1-experimental",
    geometry=GeometryProfile(
        finder_count=3,
        tile_width_cells=8,
        tile_height_cells=8,
        pilot_cells_per_tile=8,
        colored_core_ratio=0.75,
    ),
    colors=ColorProfile(
        profile_id=ColorProfileId.C8_F,
        palette_rgb=(
            (220, 35, 45),
            (25, 165, 75),
            (35, 85, 215),
            (235, 195, 30),
            (30, 190, 190),
            (210, 55, 190),
            (240, 110, 25),
            (115, 65, 210),
        ),
        erasure_threshold=2.0,
        guard_rgb=(245, 245, 245),
    ),
    inner_fec=InnerFecProfile(header_redundancy=0.40, payload_redundancy=0.20),
    frame_rate=10,
    chunk_size_bytes=64 * 1024,
    outer_repair_overhead=0.20,
    tile_pilot_offsets=(
        (0, 0, 0),
        (7, 0, 1),
        (0, 7, 2),
        (7, 7, 3),
        (3, 0, 4),
        (7, 3, 5),
        (3, 7, 6),
        (0, 3, 7),
    ),
    experimental=True,
)

DMOFT_BW_D = OpticalProfile(
    name="DMOFT-BW-D0",
    profile_version="0.1-experimental",
    geometry=GeometryProfile(
        finder_count=3,
        tile_width_cells=8,
        tile_height_cells=8,
        pilot_cells_per_tile=2,
        colored_core_ratio=0.75,
    ),
    colors=ColorProfile(
        profile_id=ColorProfileId.BW_D,
        palette_rgb=((20, 20, 20), (235, 235, 235)),
        erasure_threshold=2.0,
        guard_rgb=(128, 128, 128),
    ),
    inner_fec=InnerFecProfile(header_redundancy=0.40, payload_redundancy=0.20),
    frame_rate=8,
    chunk_size_bytes=64 * 1024,
    outer_repair_overhead=0.25,
    tile_pilot_offsets=((0, 0, 0), (7, 7, 1)),
    experimental=True,
)

_PROFILES_BY_CODE = {
    ColorProfileCode.C4_R: DMOFT_C4_R1,
    ColorProfileCode.C8_F: DMOFT_C8_F,
    ColorProfileCode.BW_D: DMOFT_BW_D,
}


def optical_profile_for_code(code: ColorProfileCode) -> OpticalProfile:
    if not isinstance(code, ColorProfileCode):
        raise ValueError("color profile code must be a ColorProfileCode")
    return _PROFILES_BY_CODE[code]


def color_code_for_profile(profile: OpticalProfile) -> ColorProfileCode:
    for code, registered in _PROFILES_BY_CODE.items():
        if profile == registered:
            return code
    raise ValueError("optical profile is not registered for wire transport")
