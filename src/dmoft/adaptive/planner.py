"""Conservative adaptive PrismGlyph profile planner."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence

import numpy as np

from dmoft.adaptive.models import (
    ActivationEvidence,
    ActivationState,
    AdaptiveDecision,
    CandidateEvaluation,
    ChannelMeasurement,
    DecisionConstraints,
    OpticalCandidate,
    PayloadDescriptor,
    PayloadKind,
    PayloadPolicy,
)
from dmoft.optical.radix import RadixBlockProfile

_CONTROL_COLOR_LABELS = frozenset(("black", "white"))


def plan_adaptive_profile(
    payload: PayloadDescriptor,
    candidates: Sequence[OpticalCandidate],
    measurements: Mapping[str, ChannelMeasurement],
    *,
    constraints: DecisionConstraints,
    activation_evidence: Mapping[str, ActivationEvidence] | None = None,
) -> AdaptiveDecision:
    """Evaluate measured candidates and return a deterministic, auditable decision."""

    if not candidates:
        raise ValueError("at least one optical candidate is required")
    candidate_ids = [candidate.candidate_id for candidate in candidates]
    if len(set(candidate_ids)) != len(candidate_ids):
        raise ValueError("candidate identifiers must be unique")
    unknown_measurements = sorted(set(measurements) - set(candidate_ids))
    if unknown_measurements:
        raise ValueError(
            f"measurements reference unknown candidates: {', '.join(unknown_measurements)}"
        )
    evidence_by_id = activation_evidence or {}
    unknown_evidence = sorted(set(evidence_by_id) - set(candidate_ids))
    if unknown_evidence:
        raise ValueError(
            f"activation evidence references unknown candidates: {', '.join(unknown_evidence)}"
        )
    channel_contexts = {measurement.channel_context_id for measurement in measurements.values()}
    if len(channel_contexts) > 1:
        raise ValueError("candidate measurements must share one channel_context_id")
    payload_policy = payload_policy_for(payload)
    evaluations = tuple(
        _evaluate_candidate(
            candidate,
            measurements.get(candidate.candidate_id),
            payload=payload,
            payload_policy=payload_policy,
            constraints=constraints,
            evidence=evidence_by_id.get(candidate.candidate_id, ActivationEvidence()),
        )
        for candidate in candidates
    )
    eligible = [evaluation for evaluation in evaluations if evaluation.eligible]
    selected = max(
        eligible,
        key=lambda evaluation: (
            evaluation.score_bytes_per_second_per_area,
            evaluation.conservative_frame_acceptance,
            -next(
                candidate.radix
                for candidate in candidates
                if candidate.candidate_id == evaluation.candidate_id
            ),
            evaluation.candidate_id,
        ),
        default=None,
    )
    active_ids = {
        evaluation.candidate_id
        for evaluation in evaluations
        if evaluation.activation_state is ActivationState.ACTIVE and evaluation.eligible
    }
    fallback_chain = tuple(
        evaluation.candidate_id
        for evaluation in sorted(
            (evaluation for evaluation in evaluations if evaluation.candidate_id in active_ids),
            key=lambda evaluation: (
                -evaluation.score_bytes_per_second_per_area,
                evaluation.candidate_id,
            ),
        )
    )
    return AdaptiveDecision(
        selected_candidate_id=selected.candidate_id if selected is not None else None,
        wire_activation_allowed=(
            selected is not None and selected.activation_state is ActivationState.ACTIVE
        ),
        payload_policy=payload_policy,
        evaluations=tuple(
            sorted(
                evaluations,
                key=lambda evaluation: (
                    -evaluation.score_bytes_per_second_per_area,
                    evaluation.candidate_id,
                ),
            )
        ),
        fallback_chain=fallback_chain,
    )


def payload_policy_for(payload: PayloadDescriptor) -> PayloadPolicy:
    if payload.kind is PayloadKind.SLH_DSA_SIGNATURE:
        return PayloadPolicy("never", "systematic-first", 0.15, 1e-12, 0.20)
    if payload.kind is PayloadKind.AI_CONTEXT:
        return PayloadPolicy("structural", "priority-systematic-tiers", 0.20, 1e-9, 0.15)
    if payload.kind is PayloadKind.IDENTITY_CREDENTIAL:
        return PayloadPolicy("profile-defined", "trust-chain-first", 0.30, 1e-12, 0.25)
    if payload.kind is PayloadKind.SECURE_FILE:
        return PayloadPolicy("inspect-before-encryption", "manifest-first", 0.15, 1e-10, 0.20)
    return PayloadPolicy("caller-policy", "systematic-first", 0.10, 1e-9, 0.20)


def palette_separation(
    candidate: OpticalCandidate,
    measurement: ChannelMeasurement,
    *,
    regularization: float = 1e-6,
) -> tuple[float, float]:
    """Return minimum and harmonic pooled Mahalanobis color separation."""

    if regularization <= 0:
        raise ValueError("regularization must be positive")
    by_label = {observation.label: observation for observation in measurement.observations}
    missing = [label for label in candidate.palette_labels if label not in by_label]
    if missing:
        raise ValueError(f"measurement is missing palette observations: {', '.join(missing)}")
    distances: list[float] = []
    identity = np.eye(3, dtype=np.float64)
    for left_index, left_label in enumerate(candidate.palette_labels):
        left = by_label[left_label]
        for right_label in candidate.palette_labels[left_index + 1 :]:
            right = by_label[right_label]
            difference = np.asarray(left.mean_rgb, dtype=np.float64) - np.asarray(
                right.mean_rgb, dtype=np.float64
            )
            pooled = (
                np.asarray(left.covariance_rgb, dtype=np.float64)
                + np.asarray(right.covariance_rgb, dtype=np.float64)
            ) / 2.0
            inverse = np.linalg.pinv(pooled + (regularization * identity))
            squared = float(difference.T @ inverse @ difference)
            distances.append(math.sqrt(max(0.0, squared)))
    minimum = min(distances)
    harmonic = len(distances) / sum(1.0 / max(distance, regularization) for distance in distances)
    return minimum, harmonic


def wilson_interval(successes: int, trials: int, *, z: float = 1.96) -> tuple[float, float]:
    """Return the Wilson score interval for one bounded Bernoulli rate."""

    if type(successes) is not int or type(trials) is not int or trials <= 0:
        raise ValueError("successes and trials must be integers with trials > 0")
    if not 0 <= successes <= trials:
        raise ValueError("successes must be in 0..trials")
    if not 0.1 <= z <= 6.0:
        raise ValueError("z must be in 0.1..6")
    proportion = successes / trials
    denominator = 1.0 + ((z * z) / trials)
    center = proportion + ((z * z) / (2.0 * trials))
    margin = z * math.sqrt(
        (proportion * (1.0 - proportion) / trials) + ((z * z) / (4.0 * trials * trials))
    )
    return max(0.0, (center - margin) / denominator), min(1.0, (center + margin) / denominator)


def _evaluate_candidate(
    candidate: OpticalCandidate,
    measurement: ChannelMeasurement | None,
    *,
    payload: PayloadDescriptor,
    payload_policy: PayloadPolicy,
    constraints: DecisionConstraints,
    evidence: ActivationEvidence,
) -> CandidateEvaluation:
    reasons: list[str] = []
    activation_state = _activation_state(candidate, evidence)
    if measurement is None:
        return CandidateEvaluation(
            candidate_id=candidate.candidate_id,
            eligible=False,
            activation_state=ActivationState.REJECTED,
            score_bytes_per_second_per_area=0.0,
            authenticated_throughput_lower_bound=0.0,
            protected_payload_bytes_per_frame=0,
            effective_outer_repair_overhead=max(
                candidate.outer_repair_overhead,
                payload_policy.minimum_outer_repair_overhead,
            ),
            estimated_capture_seconds=None,
            conservative_frame_acceptance=0.0,
            conservative_symbol_erasure=1.0,
            minimum_palette_separation=0.0,
            harmonic_palette_separation=0.0,
            reasons=("no candidate-specific channel measurement",),
        )
    if measurement.candidate_id != candidate.candidate_id:
        raise ValueError("measurement candidate_id does not match candidate")
    if (
        constraints.now_unix < measurement.measured_at_unix
        or constraints.now_unix > measurement.expires_at_unix
        or constraints.now_unix - measurement.measured_at_unix
        > constraints.maximum_measurement_age_seconds
    ):
        reasons.append("channel measurement is expired or too old")
    if (
        candidate.reserved_control_colors_in_payload
        or _CONTROL_COLOR_LABELS.intersection(candidate.palette_labels)
    ) and not constraints.allow_control_colors_in_payload:
        reasons.append("payload palette uses a reserved monochrome control color")
    if measurement.projected_pixels_per_cell < candidate.minimum_projected_pixels:
        reasons.append("projected camera pixels per cell are below the candidate minimum")

    try:
        minimum_separation, harmonic_separation = palette_separation(candidate, measurement)
    except ValueError as error:
        reasons.append(str(error))
        minimum_separation = harmonic_separation = 0.0
    if minimum_separation < candidate.minimum_palette_separation:
        reasons.append("minimum measured palette separation is below threshold")

    accepted_lower, _ = wilson_interval(
        measurement.accepted_frames,
        measurement.frame_trials,
        z=constraints.confidence_z,
    )
    _, rejection_upper = wilson_interval(
        measurement.frame_trials - measurement.accepted_frames,
        measurement.frame_trials,
        z=constraints.confidence_z,
    )
    _, erasure_upper = wilson_interval(
        measurement.erased_symbols,
        measurement.symbol_trials,
        z=constraints.confidence_z,
    )
    if rejection_upper > candidate.maximum_frame_rejection:
        reasons.append("conservative frame rejection exceeds candidate limit")
    if erasure_upper > candidate.maximum_symbol_erasure:
        reasons.append("conservative symbol erasure exceeds candidate limit")

    radix_profile = RadixBlockProfile(candidate.radix)
    usable_cells = math.floor(candidate.payload_cells_per_frame * (1.0 - candidate.pilot_fraction))
    raw_bytes = (usable_cells * math.log2(candidate.radix)) / 8.0
    protected_payload_bytes = math.floor(
        raw_bytes * radix_profile.packing_efficiency * (1.0 - candidate.inner_redundancy)
    )
    effective_outer_overhead = max(
        candidate.outer_repair_overhead,
        payload_policy.minimum_outer_repair_overhead,
    )
    authenticated_throughput = (
        accepted_lower
        * measurement.measured_fps
        * protected_payload_bytes
        / (1.0 + effective_outer_overhead)
    )
    score = authenticated_throughput / candidate.displayed_area_cells
    estimated_capture_seconds = (
        payload.byte_count / authenticated_throughput if authenticated_throughput > 0.0 else None
    )
    eligible = not reasons
    if not eligible:
        score = 0.0
        authenticated_throughput = 0.0
        estimated_capture_seconds = None
        activation_state = ActivationState.REJECTED
    elif activation_state is ActivationState.RESEARCH_ONLY:
        reasons.append("activation gates are incomplete; research recommendation only")
    elif activation_state is ActivationState.READY_FOR_WIRE_ID:
        reasons.append("activation gates passed; negotiated wire identifiers are still required")
    return CandidateEvaluation(
        candidate_id=candidate.candidate_id,
        eligible=eligible,
        activation_state=activation_state,
        score_bytes_per_second_per_area=score,
        authenticated_throughput_lower_bound=authenticated_throughput,
        protected_payload_bytes_per_frame=protected_payload_bytes,
        effective_outer_repair_overhead=effective_outer_overhead,
        estimated_capture_seconds=estimated_capture_seconds,
        conservative_frame_acceptance=accepted_lower,
        conservative_symbol_erasure=erasure_upper,
        minimum_palette_separation=minimum_separation,
        harmonic_palette_separation=harmonic_separation,
        reasons=tuple(reasons),
    )


def _activation_state(candidate: OpticalCandidate, evidence: ActivationEvidence) -> ActivationState:
    if candidate.baseline_active:
        return ActivationState.ACTIVE
    if evidence.all_passed:
        return ActivationState.READY_FOR_WIRE_ID
    return ActivationState.RESEARCH_ONLY
