"""Contracts for measured, payload-aware optical profile decisions."""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Any


class PayloadKind(StrEnum):
    SLH_DSA_SIGNATURE = "slh-dsa-signature"
    AI_CONTEXT = "ai-context"
    IDENTITY_CREDENTIAL = "identity-credential"
    SECURE_FILE = "secure-file"
    GENERIC = "generic"


class GlyphShape(StrEnum):
    SQUARE = "square"
    ROUNDED_SQUARE = "rounded-square"
    CIRCLE = "circle"
    HEXAGON = "hexagon"


class Lattice(StrEnum):
    SQUARE = "square"
    HEXAGONAL = "hexagonal"


class ActivationState(StrEnum):
    ACTIVE = "active"
    READY_FOR_WIRE_ID = "ready-for-wire-id"
    RESEARCH_ONLY = "research-only"
    REJECTED = "rejected"


@dataclass(frozen=True, slots=True)
class PayloadDescriptor:
    kind: PayloadKind
    byte_count: int

    def __post_init__(self) -> None:
        if type(self.byte_count) is not int or self.byte_count <= 0:
            raise ValueError("payload byte_count must be a positive integer")


@dataclass(frozen=True, slots=True)
class PayloadPolicy:
    compression: str
    schedule: str
    strongest_region_fraction: float
    reconstruction_failure_target: float
    minimum_outer_repair_overhead: float


@dataclass(frozen=True, slots=True)
class ColorObservation:
    label: str
    mean_rgb: tuple[float, float, float]
    covariance_rgb: tuple[
        tuple[float, float, float],
        tuple[float, float, float],
        tuple[float, float, float],
    ]
    sample_count: int

    def __post_init__(self) -> None:
        if not self.label or len(self.label) > 64:
            raise ValueError("color observation label must contain 1..64 characters")
        if any(not 0.0 <= value <= 255.0 for value in self.mean_rgb):
            raise ValueError("observed RGB mean must be in 0..255")
        if type(self.sample_count) is not int or self.sample_count < 2:
            raise ValueError("color observation requires at least two samples")
        for row_index, row in enumerate(self.covariance_rgb):
            for column_index, value in enumerate(row):
                if not math.isfinite(value):
                    raise ValueError("color covariance must be finite")
                if row_index == column_index and value < 0.0:
                    raise ValueError("color covariance diagonal must be non-negative")
                if abs(value - self.covariance_rgb[column_index][row_index]) > 1e-9:
                    raise ValueError("color covariance must be symmetric")
        a, b, c = self.covariance_rgb[0]
        _, d, e = self.covariance_rgb[1]
        _, _, f = self.covariance_rgb[2]
        tolerance = 1e-9
        principal_minors = (
            a,
            d,
            f,
            (a * d) - (b * b),
            (a * f) - (c * c),
            (d * f) - (e * e),
            (a * d * f) + (2 * b * c * e) - (a * e * e) - (d * c * c) - (f * b * b),
        )
        if any(minor < -tolerance for minor in principal_minors):
            raise ValueError("color covariance must be positive semidefinite")


@dataclass(frozen=True, slots=True)
class ChannelMeasurement:
    candidate_id: str
    channel_context_id: str
    calibration_revision: int
    observations: tuple[ColorObservation, ...]
    frame_trials: int
    accepted_frames: int
    symbol_trials: int
    erased_symbols: int
    measured_fps: float
    projected_pixels_per_cell: float
    blur_sigma: float
    measured_at_unix: int
    expires_at_unix: int

    def __post_init__(self) -> None:
        if not self.candidate_id or len(self.candidate_id) > 96:
            raise ValueError("candidate_id must contain 1..96 characters")
        if not self.channel_context_id or len(self.channel_context_id) > 128:
            raise ValueError("channel_context_id must contain 1..128 characters")
        if type(self.calibration_revision) is not int or self.calibration_revision < 0:
            raise ValueError("calibration_revision must be a non-negative integer")
        if len({observation.label for observation in self.observations}) != len(self.observations):
            raise ValueError("color observation labels must be unique")
        if type(self.frame_trials) is not int or self.frame_trials <= 0:
            raise ValueError("frame_trials must be a positive integer")
        if not 0 <= self.accepted_frames <= self.frame_trials:
            raise ValueError("accepted_frames must be in 0..frame_trials")
        if type(self.symbol_trials) is not int or self.symbol_trials <= 0:
            raise ValueError("symbol_trials must be a positive integer")
        if not 0 <= self.erased_symbols <= self.symbol_trials:
            raise ValueError("erased_symbols must be in 0..symbol_trials")
        if not 0.1 <= self.measured_fps <= 240.0:
            raise ValueError("measured_fps must be in 0.1..240")
        if not 0.1 <= self.projected_pixels_per_cell <= 1000.0:
            raise ValueError("projected_pixels_per_cell must be in 0.1..1000")
        if not 0.0 <= self.blur_sigma <= 100.0:
            raise ValueError("blur_sigma must be in 0..100")
        if type(self.measured_at_unix) is not int or self.measured_at_unix < 0:
            raise ValueError("measured_at_unix must be a non-negative integer")
        if type(self.expires_at_unix) is not int or self.expires_at_unix <= self.measured_at_unix:
            raise ValueError("expires_at_unix must be after measured_at_unix")


@dataclass(frozen=True, slots=True)
class ActivationEvidence:
    deterministic_vectors_passed: bool = False
    fault_injection_passed: bool = False
    downgrade_tests_passed: bool = False
    physical_matrix_passed: bool = False
    baseline_throughput_beaten: bool = False
    resource_limits_passed: bool = False
    independent_review_passed: bool = False

    @property
    def all_passed(self) -> bool:
        return all(asdict(self).values())


@dataclass(frozen=True, slots=True)
class OpticalCandidate:
    candidate_id: str
    palette_labels: tuple[str, ...]
    glyph_shape: GlyphShape
    lattice: Lattice
    payload_cells_per_frame: int
    displayed_area_cells: float
    pilot_fraction: float
    colored_core_ratio: float
    inner_redundancy: float
    outer_repair_overhead: float
    minimum_projected_pixels: float
    minimum_palette_separation: float
    maximum_frame_rejection: float
    maximum_symbol_erasure: float
    baseline_active: bool = False
    reserved_control_colors_in_payload: bool = False

    def __post_init__(self) -> None:
        if not self.candidate_id or len(self.candidate_id) > 96:
            raise ValueError("candidate_id must contain 1..96 characters")
        if not 2 <= len(self.palette_labels) <= 16:
            raise ValueError("candidate palette must contain 2..16 states")
        if len(set(self.palette_labels)) != len(self.palette_labels):
            raise ValueError("candidate palette labels must be unique")
        if type(self.payload_cells_per_frame) is not int or self.payload_cells_per_frame <= 0:
            raise ValueError("payload_cells_per_frame must be a positive integer")
        if self.displayed_area_cells <= 0:
            raise ValueError("displayed_area_cells must be positive")
        for name, value in (
            ("pilot_fraction", self.pilot_fraction),
            ("inner_redundancy", self.inner_redundancy),
            ("outer_repair_overhead", self.outer_repair_overhead),
            ("maximum_frame_rejection", self.maximum_frame_rejection),
            ("maximum_symbol_erasure", self.maximum_symbol_erasure),
        ):
            if not 0.0 <= value < 1.0:
                raise ValueError(f"{name} must be in 0..1")
        if not 0.50 <= self.colored_core_ratio <= 0.90:
            raise ValueError("colored_core_ratio must be in 0.50..0.90")
        if self.minimum_projected_pixels <= 0 or self.minimum_palette_separation <= 0:
            raise ValueError("candidate measurement thresholds must be positive")

    @property
    def radix(self) -> int:
        return len(self.palette_labels)


@dataclass(frozen=True, slots=True)
class DecisionConstraints:
    now_unix: int
    confidence_z: float = 1.96
    maximum_measurement_age_seconds: int = 7 * 24 * 60 * 60
    allow_control_colors_in_payload: bool = False

    def __post_init__(self) -> None:
        if type(self.now_unix) is not int or self.now_unix < 0:
            raise ValueError("now_unix must be a non-negative integer")
        if not 0.1 <= self.confidence_z <= 6.0:
            raise ValueError("confidence_z must be in 0.1..6")
        if (
            type(self.maximum_measurement_age_seconds) is not int
            or self.maximum_measurement_age_seconds <= 0
        ):
            raise ValueError("maximum_measurement_age_seconds must be positive")


@dataclass(frozen=True, slots=True)
class CandidateEvaluation:
    candidate_id: str
    eligible: bool
    activation_state: ActivationState
    score_bytes_per_second_per_area: float
    authenticated_throughput_lower_bound: float
    protected_payload_bytes_per_frame: int
    effective_outer_repair_overhead: float
    estimated_capture_seconds: float | None
    conservative_frame_acceptance: float
    conservative_symbol_erasure: float
    minimum_palette_separation: float
    harmonic_palette_separation: float
    reasons: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AdaptiveDecision:
    selected_candidate_id: str | None
    wire_activation_allowed: bool
    payload_policy: PayloadPolicy
    evaluations: tuple[CandidateEvaluation, ...]
    fallback_chain: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
