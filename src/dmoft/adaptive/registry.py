"""Bounded candidate registry for PrismGlyph research decisions."""

from dmoft.adaptive.models import GlyphShape, Lattice, OpticalCandidate

_FRAME_PAYLOAD_CELLS = 224 * 192
_DISPLAYED_AREA_CELLS = 240.0 * 240.0


def default_optical_candidates() -> tuple[OpticalCandidate, ...]:
    """Return released and research candidates without activating new wire profiles."""

    return (
        _candidate(
            "DMOFT-C4-R1",
            ("red", "green", "blue", "yellow"),
            GlyphShape.SQUARE,
            Lattice.SQUARE,
            pilot_fraction=4 / 64,
            core_ratio=0.75,
            outer_repair_overhead=0.20,
            baseline_active=True,
        ),
        _candidate(
            "PRISM-C6-RSQ0",
            ("red", "green", "blue", "yellow", "cyan", "magenta"),
            GlyphShape.ROUNDED_SQUARE,
            Lattice.SQUARE,
            pilot_fraction=6 / 64,
            core_ratio=0.75,
            outer_repair_overhead=0.20,
        ),
        _candidate(
            "PRISM-C6-HX0",
            ("red", "green", "blue", "yellow", "cyan", "magenta"),
            GlyphShape.HEXAGON,
            Lattice.HEXAGONAL,
            pilot_fraction=6 / 64,
            core_ratio=0.72,
            outer_repair_overhead=0.20,
        ),
        _candidate(
            "PRISM-C8-C0",
            (
                "red",
                "green",
                "blue",
                "yellow",
                "cyan",
                "magenta",
                "orange",
                "violet",
            ),
            GlyphShape.CIRCLE,
            Lattice.SQUARE,
            pilot_fraction=8 / 64,
            core_ratio=0.75,
            outer_repair_overhead=0.22,
        ),
        _candidate(
            "DMOFT-BW-D0",
            ("black", "white"),
            GlyphShape.SQUARE,
            Lattice.SQUARE,
            pilot_fraction=2 / 64,
            core_ratio=0.75,
            outer_repair_overhead=0.25,
            reserved_control_colors_in_payload=True,
        ),
    )


def _candidate(
    candidate_id: str,
    palette_labels: tuple[str, ...],
    glyph_shape: GlyphShape,
    lattice: Lattice,
    *,
    pilot_fraction: float,
    core_ratio: float,
    outer_repair_overhead: float,
    baseline_active: bool = False,
    reserved_control_colors_in_payload: bool = False,
) -> OpticalCandidate:
    return OpticalCandidate(
        candidate_id=candidate_id,
        palette_labels=palette_labels,
        glyph_shape=glyph_shape,
        lattice=lattice,
        payload_cells_per_frame=_FRAME_PAYLOAD_CELLS,
        displayed_area_cells=_DISPLAYED_AREA_CELLS,
        pilot_fraction=pilot_fraction,
        colored_core_ratio=core_ratio,
        inner_redundancy=0.20,
        outer_repair_overhead=outer_repair_overhead,
        minimum_projected_pixels=4.0,
        minimum_palette_separation=3.0,
        maximum_frame_rejection=0.20,
        maximum_symbol_erasure=0.08,
        baseline_active=baseline_active,
        reserved_control_colors_in_payload=reserved_control_colors_in_payload,
    )
