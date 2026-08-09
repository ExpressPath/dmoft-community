import numpy as np
import pytest

from dmoft.optical import ERASURE, PaletteModel, classify_color, classify_colors


@pytest.fixture
def palette_model() -> PaletteModel:
    return PaletteModel(
        means=np.array(
            [
                [220.0, 35.0, 45.0],
                [25.0, 165.0, 75.0],
                [35.0, 85.0, 215.0],
                [235.0, 195.0, 30.0],
            ]
        ),
        inverse_covariances=np.repeat(np.eye(3)[None, :, :] / 100.0, 4, axis=0),
    )


def test_classifies_a_calibrated_color(palette_model: PaletteModel) -> None:
    result = classify_color(
        np.array([218.0, 38.0, 47.0]),
        palette_model,
        erasure_threshold=2.0,
    )

    assert result.decoded_symbol == 0
    assert result.second_likely_symbol != 0
    assert result.confidence > 2.0


def test_marks_ambiguous_color_as_erasure(palette_model: PaletteModel) -> None:
    midpoint = (palette_model.means[0] + palette_model.means[3]) / 2

    result = classify_color(midpoint, palette_model, erasure_threshold=2.0)

    assert result.decoded_symbol == ERASURE
    assert result.erasure_probability == 1.0


def test_rejects_invalid_observation_shape(palette_model: PaletteModel) -> None:
    with pytest.raises(ValueError, match="shape"):
        classify_color(np.array([1.0, 2.0]), palette_model, erasure_threshold=2.0)


def test_rejects_invalid_palette_shapes_and_values() -> None:
    with pytest.raises(ValueError, match="means"):
        PaletteModel(np.zeros((4, 2)), np.zeros((4, 3, 3)))
    with pytest.raises(ValueError, match="inverse_covariances"):
        PaletteModel(np.zeros((4, 3)), np.zeros((3, 3, 3)))
    with pytest.raises(ValueError, match="finite"):
        PaletteModel(np.full((4, 3), np.nan), np.zeros((4, 3, 3)))


def test_rejects_negative_threshold(palette_model: PaletteModel) -> None:
    with pytest.raises(ValueError, match="negative"):
        classify_color(np.zeros(3), palette_model, erasure_threshold=-1.0)


def test_batch_classification_preserves_soft_decisions(palette_model: PaletteModel) -> None:
    midpoint = (palette_model.means[0] + palette_model.means[3]) / 2
    observed = np.stack([palette_model.means[1], midpoint])

    result = classify_colors(observed, palette_model, erasure_threshold=2.0)

    assert result.decoded_symbols[0] == 1
    assert result.decoded_symbols[1] == ERASURE
    assert result.second_likely_symbols.shape == (2,)
