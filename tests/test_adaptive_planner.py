import json

import pytest

from dmoft.adaptive import (
    ActivationEvidence,
    ActivationState,
    ChannelMeasurement,
    ColorObservation,
    DecisionConstraints,
    PayloadDescriptor,
    PayloadKind,
    default_optical_candidates,
    parse_adaptive_plan_json,
    plan_adaptive_profile,
)

_RGB_BY_LABEL = {
    "red": (220.0, 35.0, 45.0),
    "green": (25.0, 165.0, 75.0),
    "blue": (35.0, 85.0, 215.0),
    "yellow": (235.0, 195.0, 30.0),
    "cyan": (30.0, 190.0, 190.0),
    "magenta": (210.0, 55.0, 190.0),
    "orange": (240.0, 110.0, 25.0),
    "violet": (115.0, 65.0, 210.0),
    "black": (20.0, 20.0, 20.0),
    "white": (235.0, 235.0, 235.0),
}


def _measurement(candidate_id: str, labels: tuple[str, ...]) -> ChannelMeasurement:
    observations = tuple(
        ColorObservation(
            label,
            _RGB_BY_LABEL[label],
            ((25.0, 0.0, 0.0), (0.0, 25.0, 0.0), (0.0, 0.0, 25.0)),
            100,
        )
        for label in labels
    )
    return ChannelMeasurement(
        candidate_id=candidate_id,
        channel_context_id="display-a/camera-b/indoor-30cm",
        calibration_revision=1,
        observations=observations,
        frame_trials=1000,
        accepted_frames=990,
        symbol_trials=100_000,
        erased_symbols=100,
        measured_fps=12.0,
        projected_pixels_per_cell=8.0,
        blur_sigma=0.4,
        measured_at_unix=1000,
        expires_at_unix=3000,
    )


def test_planner_can_recommend_six_colors_without_wire_activation() -> None:
    candidates = default_optical_candidates()[:2]
    measurements = {
        candidate.candidate_id: _measurement(candidate.candidate_id, candidate.palette_labels)
        for candidate in candidates
    }

    decision = plan_adaptive_profile(
        PayloadDescriptor(PayloadKind.SLH_DSA_SIGNATURE, 49_856),
        candidates,
        measurements,
        constraints=DecisionConstraints(now_unix=2000),
    )

    assert decision.selected_candidate_id == "PRISM-C6-RSQ0"
    assert decision.wire_activation_allowed is False
    assert decision.payload_policy.compression == "never"
    assert decision.payload_policy.schedule == "systematic-first"
    assert decision.evaluations[0].activation_state is ActivationState.RESEARCH_ONLY


def test_all_activation_evidence_still_requires_wire_identifier() -> None:
    candidate = default_optical_candidates()[1]
    evidence = ActivationEvidence(True, True, True, True, True, True, True)

    decision = plan_adaptive_profile(
        PayloadDescriptor(PayloadKind.GENERIC, 1024),
        (candidate,),
        {candidate.candidate_id: _measurement(candidate.candidate_id, candidate.palette_labels)},
        constraints=DecisionConstraints(now_unix=2000),
        activation_evidence={candidate.candidate_id: evidence},
    )

    assert decision.evaluations[0].activation_state is ActivationState.READY_FOR_WIRE_ID
    assert decision.wire_activation_allowed is False


def test_expired_measurement_is_rejected() -> None:
    candidate = default_optical_candidates()[0]
    decision = plan_adaptive_profile(
        PayloadDescriptor(PayloadKind.SECURE_FILE, 1024),
        (candidate,),
        {candidate.candidate_id: _measurement(candidate.candidate_id, candidate.palette_labels)},
        constraints=DecisionConstraints(now_unix=4000),
    )

    assert decision.selected_candidate_id is None
    assert decision.evaluations[0].activation_state is ActivationState.REJECTED
    assert "expired" in decision.evaluations[0].reasons[0]


def test_strict_adaptive_json_parser() -> None:
    candidate = default_optical_candidates()[0]
    measurement = _measurement(candidate.candidate_id, candidate.palette_labels)
    document = {
        "payload": {"kind": "generic", "byte_count": 128},
        "constraints": {"now_unix": 2000},
        "measurements": [
            {
                "candidate_id": measurement.candidate_id,
                "channel_context_id": measurement.channel_context_id,
                "calibration_revision": measurement.calibration_revision,
                "observations": [
                    {
                        "label": observation.label,
                        "mean_rgb": observation.mean_rgb,
                        "covariance_rgb": observation.covariance_rgb,
                        "sample_count": observation.sample_count,
                    }
                    for observation in measurement.observations
                ],
                "frame_trials": measurement.frame_trials,
                "accepted_frames": measurement.accepted_frames,
                "symbol_trials": measurement.symbol_trials,
                "erased_symbols": measurement.erased_symbols,
                "measured_fps": measurement.measured_fps,
                "projected_pixels_per_cell": measurement.projected_pixels_per_cell,
                "blur_sigma": measurement.blur_sigma,
                "measured_at_unix": measurement.measured_at_unix,
                "expires_at_unix": measurement.expires_at_unix,
            }
        ],
    }

    parsed = parse_adaptive_plan_json(json.dumps(document).encode())

    assert parsed.payload.byte_count == 128
    assert parsed.measurements[candidate.candidate_id] == measurement


def test_planner_rejects_mixed_channel_contexts() -> None:
    first, second = default_optical_candidates()[:2]
    first_measurement = _measurement(first.candidate_id, first.palette_labels)
    second_measurement = _measurement(second.candidate_id, second.palette_labels)
    second_measurement = ChannelMeasurement(
        candidate_id=second_measurement.candidate_id,
        channel_context_id="another-channel",
        calibration_revision=second_measurement.calibration_revision,
        observations=second_measurement.observations,
        frame_trials=second_measurement.frame_trials,
        accepted_frames=second_measurement.accepted_frames,
        symbol_trials=second_measurement.symbol_trials,
        erased_symbols=second_measurement.erased_symbols,
        measured_fps=second_measurement.measured_fps,
        projected_pixels_per_cell=second_measurement.projected_pixels_per_cell,
        blur_sigma=second_measurement.blur_sigma,
        measured_at_unix=second_measurement.measured_at_unix,
        expires_at_unix=second_measurement.expires_at_unix,
    )

    with pytest.raises(ValueError, match="channel_context_id"):
        plan_adaptive_profile(
            PayloadDescriptor(PayloadKind.GENERIC, 128),
            (first, second),
            {
                first.candidate_id: first_measurement,
                second.candidate_id: second_measurement,
            },
            constraints=DecisionConstraints(now_unix=2000),
        )
