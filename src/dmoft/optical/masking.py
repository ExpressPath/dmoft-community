"""Deterministic reversible masks for spatial and temporal color separation."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

_MASK_COEFFICIENTS: tuple[tuple[int, int, int, int, int, int], ...] = (
    (0, 0, 0, 0, 0, 0),
    (1, 1, 0, 0, 0, 0),
    (1, 2, 1, 0, 0, 0),
    (2, 1, 1, 1, 0, 0),
    (3, 1, 2, 0, 1, 0),
    (1, 3, 2, 0, 0, 1),
    (2, 3, 1, 1, 1, 0),
    (3, 2, 1, 1, 0, 1),
    (1, 1, 3, 2, 1, 1),
    (4, 1, 1, 1, 2, 0),
    (1, 4, 2, 1, 0, 2),
    (3, 4, 1, 2, 1, 0),
    (4, 3, 2, 2, 0, 1),
    (5, 2, 3, 1, 1, 2),
    (2, 5, 3, 1, 2, 1),
    (5, 5, 1, 2, 2, 2),
)


@dataclass(frozen=True, slots=True)
class MaskWeights:
    spatial: float = 1.0
    temporal: float = 0.35
    runs: float = 0.45
    luminance: float = 0.10

    def __post_init__(self) -> None:
        for name, value in (
            ("spatial", self.spatial),
            ("temporal", self.temporal),
            ("runs", self.runs),
            ("luminance", self.luminance),
        ):
            if not 0.0 <= value <= 1000.0:
                raise ValueError(f"{name} mask weight must be in 0..1000")


@dataclass(frozen=True, slots=True)
class MaskScore:
    mask_id: int
    total: float
    spatial_penalty: float
    temporal_penalty: float
    run_penalty: float
    luminance_penalty: float


def apply_symbol_mask(
    symbols: Sequence[int],
    *,
    radix: int,
    width: int,
    mask_id: int,
    frame_epoch: int = 0,
) -> list[int]:
    """Apply one public modular mask to a row-major symbol field."""

    _validate_field(symbols, radix=radix, width=width)
    _validate_mask_parameters(mask_id=mask_id, frame_epoch=frame_epoch)
    return [
        (symbol + _mask_delta(mask_id, index % width, index // width, frame_epoch)) % radix
        for index, symbol in enumerate(symbols)
    ]


def remove_symbol_mask(
    symbols: Sequence[int],
    *,
    radix: int,
    width: int,
    mask_id: int,
    frame_epoch: int = 0,
) -> list[int]:
    """Invert one public modular mask from a row-major symbol field."""

    _validate_field(symbols, radix=radix, width=width)
    _validate_mask_parameters(mask_id=mask_id, frame_epoch=frame_epoch)
    return [
        (symbol - _mask_delta(mask_id, index % width, index // width, frame_epoch)) % radix
        for index, symbol in enumerate(symbols)
    ]


def select_symbol_mask(
    symbols: Sequence[int],
    *,
    radix: int,
    width: int,
    distance_matrix: Sequence[Sequence[float]],
    luminance: Sequence[float] | None = None,
    previous_symbols: Sequence[int] | None = None,
    frame_epoch: int = 0,
    weights: MaskWeights | None = None,
    mask_ids: Sequence[int] = tuple(range(len(_MASK_COEFFICIENTS))),
) -> MaskScore:
    """Select the lowest-penalty deterministic mask using observed palette distances."""

    _validate_field(symbols, radix=radix, width=width)
    _validate_distance_matrix(distance_matrix, radix=radix)
    _validate_mask_parameters(mask_id=0, frame_epoch=frame_epoch)
    if previous_symbols is not None:
        _validate_field(previous_symbols, radix=radix, width=width)
        if len(previous_symbols) != len(symbols):
            raise ValueError("previous symbol field must have the same size")
    if luminance is None:
        luminance = tuple(0.0 for _ in range(radix))
    if len(luminance) != radix or any(not 0.0 <= value <= 255.0 for value in luminance):
        raise ValueError("luminance must contain one value in 0..255 per symbol")
    if not mask_ids:
        raise ValueError("at least one mask identifier is required")
    if len(set(mask_ids)) != len(mask_ids):
        raise ValueError("mask identifiers must be unique")

    selected_weights = weights if weights is not None else MaskWeights()
    scored: list[MaskScore] = []
    for mask_id in mask_ids:
        _validate_mask_parameters(mask_id=mask_id, frame_epoch=frame_epoch)
        displayed = apply_symbol_mask(
            symbols,
            radix=radix,
            width=width,
            mask_id=mask_id,
            frame_epoch=frame_epoch,
        )
        scored.append(
            _score_mask(
                displayed,
                width=width,
                distance_matrix=distance_matrix,
                luminance=luminance,
                previous_symbols=previous_symbols,
                weights=selected_weights,
                mask_id=mask_id,
            )
        )
    return min(scored, key=lambda score: (score.total, score.mask_id))


def _score_mask(
    symbols: Sequence[int],
    *,
    width: int,
    distance_matrix: Sequence[Sequence[float]],
    luminance: Sequence[float],
    previous_symbols: Sequence[int] | None,
    weights: MaskWeights,
    mask_id: int,
) -> MaskScore:
    spatial_penalty = 0.0
    run_penalty = 0.0
    neighbor_count = 0
    for index, symbol in enumerate(symbols):
        x = index % width
        for neighbor in (index + 1 if x + 1 < width else None, index + width):
            if neighbor is None or neighbor >= len(symbols):
                continue
            neighbor_symbol = symbols[neighbor]
            spatial_penalty += _confusion_penalty(distance_matrix[symbol][neighbor_symbol])
            run_penalty += float(symbol == neighbor_symbol)
            neighbor_count += 1
    if neighbor_count:
        spatial_penalty /= neighbor_count
        run_penalty /= neighbor_count

    temporal_penalty = 0.0
    if previous_symbols is not None and symbols:
        temporal_penalty = sum(
            _confusion_penalty(distance_matrix[current][previous])
            for current, previous in zip(symbols, previous_symbols, strict=True)
        ) / len(symbols)

    luminance_penalty = 0.0
    if symbols:
        palette_mean = sum(luminance) / len(luminance)
        field_mean = sum(luminance[symbol] for symbol in symbols) / len(symbols)
        luminance_penalty = abs(field_mean - palette_mean) / 255.0

    total = (
        weights.spatial * spatial_penalty
        + weights.temporal * temporal_penalty
        + weights.runs * run_penalty
        + weights.luminance * luminance_penalty
    )
    return MaskScore(
        mask_id=mask_id,
        total=total,
        spatial_penalty=spatial_penalty,
        temporal_penalty=temporal_penalty,
        run_penalty=run_penalty,
        luminance_penalty=luminance_penalty,
    )


def _confusion_penalty(distance: float) -> float:
    return 1.0 / (1.0 + distance)


def _mask_delta(mask_id: int, x: int, y: int, frame_epoch: int) -> int:
    a, b, c, d, e, f = _MASK_COEFFICIENTS[mask_id]
    return (a * x) + (b * y) + (c * frame_epoch) + (d * x * y) + (e * (x // 2)) + (f * (y // 2))


def _validate_field(symbols: Sequence[int], *, radix: int, width: int) -> None:
    if type(radix) is not int or not 2 <= radix <= 16:
        raise ValueError("radix must be an integer in 2..16")
    if type(width) is not int or width <= 0:
        raise ValueError("width must be a positive integer")
    if any(type(symbol) is not int or not 0 <= symbol < radix for symbol in symbols):
        raise ValueError("symbol field contains a value outside its radix")


def _validate_distance_matrix(distance_matrix: Sequence[Sequence[float]], *, radix: int) -> None:
    if len(distance_matrix) != radix or any(len(row) != radix for row in distance_matrix):
        raise ValueError("distance matrix must be square and match the radix")
    for row_index, row in enumerate(distance_matrix):
        for column_index, value in enumerate(row):
            if not 0.0 <= value < float("inf"):
                raise ValueError("distance matrix values must be finite and non-negative")
            if row_index == column_index and value != 0.0:
                raise ValueError("distance matrix diagonal must be zero")
            if abs(value - distance_matrix[column_index][row_index]) > 1e-9:
                raise ValueError("distance matrix must be symmetric")


def _validate_mask_parameters(*, mask_id: int, frame_epoch: int) -> None:
    if type(mask_id) is not int or not 0 <= mask_id < len(_MASK_COEFFICIENTS):
        raise ValueError(f"mask_id must be an integer in 0..{len(_MASK_COEFFICIENTS) - 1}")
    if type(frame_epoch) is not int or frame_epoch < 0:
        raise ValueError("frame_epoch must be a non-negative integer")
