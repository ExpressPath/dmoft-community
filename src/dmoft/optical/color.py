from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from numpy.typing import NDArray

ERASURE = -1


@dataclass(frozen=True, slots=True)
class PaletteModel:
    """Observed camera-side color distributions for one frame or tile."""

    means: NDArray[np.float64]
    inverse_covariances: NDArray[np.float64]

    def __post_init__(self) -> None:
        if self.means.ndim != 2 or self.means.shape[1] != 3 or self.means.shape[0] < 2:
            raise ValueError("means must have shape (color_count, 3)")
        expected = (self.means.shape[0], 3, 3)
        if self.inverse_covariances.shape != expected:
            raise ValueError(f"inverse_covariances must have shape {expected}")
        if not np.isfinite(self.means).all() or not np.isfinite(self.inverse_covariances).all():
            raise ValueError("palette model must contain only finite values")


@dataclass(frozen=True, slots=True)
class SoftColorSymbol:
    most_likely_symbol: int
    second_likely_symbol: int
    confidence: float
    erasure_probability: float

    @property
    def decoded_symbol(self) -> int:
        return self.most_likely_symbol if self.erasure_probability < 1.0 else ERASURE


@dataclass(frozen=True, slots=True)
class SoftColorBatch:
    most_likely_symbols: NDArray[np.int64]
    second_likely_symbols: NDArray[np.int64]
    confidences: NDArray[np.float64]
    erasure_mask: NDArray[np.bool_]

    @property
    def decoded_symbols(self) -> NDArray[np.int64]:
        return np.where(self.erasure_mask, ERASURE, self.most_likely_symbols)


def classify_color(
    observed_rgb: NDArray[np.float64],
    model: PaletteModel,
    *,
    erasure_threshold: float,
) -> SoftColorSymbol:
    """Classify one observed cell using calibrated Mahalanobis distances.

    Confidence is the distance margin between the two closest palette states.
    Low-margin decisions are emitted as erasures instead of forced symbols.
    """

    observed = np.asarray(observed_rgb, dtype=np.float64)
    if observed.shape != (3,):
        raise ValueError("observed_rgb must have shape (3,)")
    if erasure_threshold < 0:
        raise ValueError("erasure threshold cannot be negative")

    batch = classify_colors(observed[None, :], model, erasure_threshold=erasure_threshold)
    best = int(batch.most_likely_symbols[0])
    second = int(batch.second_likely_symbols[0])
    confidence = float(batch.confidences[0])
    is_erasure = bool(batch.erasure_mask[0])

    # This is a conservative MVP score, not a calibrated posterior probability.
    erasure_probability = 1.0 if is_erasure else 0.0
    return SoftColorSymbol(best, second, confidence, erasure_probability)


def classify_colors(
    observed_rgb: NDArray[np.float64],
    model: PaletteModel,
    *,
    erasure_threshold: float,
) -> SoftColorBatch:
    """Vectorized calibrated Mahalanobis classification for multiple cells."""

    observed = np.asarray(observed_rgb, dtype=np.float64)
    if observed.ndim != 2 or observed.shape[1] != 3:
        raise ValueError("observed_rgb must have shape (cell_count, 3)")
    if not np.isfinite(observed).all():
        raise ValueError("observed_rgb must contain only finite values")
    if erasure_threshold < 0:
        raise ValueError("erasure threshold cannot be negative")

    deltas = observed[:, None, :] - model.means[None, :, :]
    distances = np.einsum(
        "nci,cij,ncj->nc",
        deltas,
        model.inverse_covariances,
        deltas,
        optimize=True,
    )
    ordering = np.argsort(distances, axis=1)
    best = np.asarray(ordering[:, 0], dtype=np.int64)
    second = np.asarray(ordering[:, 1], dtype=np.int64)
    best_distances = np.take_along_axis(distances, best[:, None], axis=1)[:, 0]
    second_distances = np.take_along_axis(distances, second[:, None], axis=1)[:, 0]
    confidences = np.asarray(second_distances - best_distances, dtype=np.float64)
    return SoftColorBatch(
        most_likely_symbols=best,
        second_likely_symbols=second,
        confidences=confidences,
        erasure_mask=np.asarray(confidences < erasure_threshold, dtype=np.bool_),
    )
