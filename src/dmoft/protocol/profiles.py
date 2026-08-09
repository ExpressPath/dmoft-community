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
    ),
    inner_fec=InnerFecProfile(
        header_redundancy=0.40,
        payload_redundancy=0.20,
    ),
    frame_rate=10,
    chunk_size_bytes=64 * 1024,
    outer_repair_overhead=0.20,
)
