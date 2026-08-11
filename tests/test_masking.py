import json
from pathlib import Path

import pytest

from dmoft.optical.masking import (
    apply_symbol_mask,
    remove_symbol_mask,
    select_symbol_mask,
)
from dmoft.optical.radix import RadixBlockProfile, encode_bytes_to_radix_symbols


def _distance_matrix(radix: int) -> tuple[tuple[float, ...], ...]:
    return tuple(
        tuple(0.0 if left == right else 10.0 for right in range(radix)) for left in range(radix)
    )


@pytest.mark.parametrize("radix", (2, 4, 6, 8, 12, 16))
@pytest.mark.parametrize("mask_id", range(16))
def test_modular_masks_are_reversible(radix: int, mask_id: int) -> None:
    source = [index % radix for index in range(35)]

    displayed = apply_symbol_mask(source, radix=radix, width=7, mask_id=mask_id, frame_epoch=9)

    assert (
        remove_symbol_mask(displayed, radix=radix, width=7, mask_id=mask_id, frame_epoch=9)
        == source
    )


def test_mask_selection_is_deterministic_and_reduces_uniform_runs() -> None:
    source = [0] * 64
    arguments = {
        "radix": 6,
        "width": 8,
        "distance_matrix": _distance_matrix(6),
        "luminance": (30.0, 70.0, 110.0, 150.0, 190.0, 230.0),
        "frame_epoch": 3,
    }

    selected = select_symbol_mask(source, **arguments)
    identity = select_symbol_mask(source, **arguments, mask_ids=(0,))

    assert selected == select_symbol_mask(source, **arguments)
    assert selected.mask_id != 0
    assert selected.total < identity.total


def test_mask_selection_rejects_asymmetric_distance_matrix() -> None:
    with pytest.raises(ValueError, match="symmetric"):
        select_symbol_mask(
            [0, 1],
            radix=2,
            width=2,
            distance_matrix=((0.0, 1.0), (2.0, 0.0)),
        )


def test_adaptive_cross_runtime_vectors() -> None:
    vector_path = Path(__file__).parents[1] / "docs" / "test-vectors" / "adaptive-v0.3.json"
    vectors = json.loads(vector_path.read_text(encoding="utf-8"))
    radix_vector = vectors["radix"]
    profile = RadixBlockProfile(radix_vector["radix"], radix_vector["block_bytes"])
    assert (
        encode_bytes_to_radix_symbols(bytes.fromhex(radix_vector["input_hex"]), profile)
        == radix_vector["symbols"]
    )

    mask_vector = vectors["mask"]
    assert (
        apply_symbol_mask(
            mask_vector["source_symbols"],
            radix=mask_vector["radix"],
            width=mask_vector["width"],
            mask_id=mask_vector["mask_id"],
            frame_epoch=mask_vector["frame_epoch"],
        )
        == mask_vector["displayed_symbols"]
    )

    selection_vector = vectors["mask_selection"]
    radix = selection_vector["radix"]
    distances = tuple(
        tuple(0.0 if left == right else float(abs(left - right) + 3) for right in range(radix))
        for left in range(radix)
    )
    assert (
        select_symbol_mask(
            selection_vector["source_symbols"],
            radix=radix,
            width=selection_vector["width"],
            distance_matrix=distances,
            luminance=selection_vector["luminance"],
            frame_epoch=selection_vector["frame_epoch"],
        ).mask_id
        == selection_vector["selected_mask_id"]
    )
