"""Strict JSON input parsing for adaptive optical decision reports."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import cast

from dmoft.adaptive.models import (
    ActivationEvidence,
    ChannelMeasurement,
    ColorObservation,
    DecisionConstraints,
    PayloadDescriptor,
    PayloadKind,
)

_MAXIMUM_MEASUREMENTS = 64
_MAXIMUM_OBSERVATIONS = 16


@dataclass(frozen=True, slots=True)
class AdaptivePlanInput:
    payload: PayloadDescriptor
    measurements: dict[str, ChannelMeasurement]
    constraints: DecisionConstraints
    activation_evidence: dict[str, ActivationEvidence]


def parse_adaptive_plan_json(data: bytes) -> AdaptivePlanInput:
    """Parse one bounded adaptive planner document with explicit numeric validation."""

    try:
        decoded = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("adaptive plan input is not valid UTF-8 JSON") from error
    document = _object(decoded, "adaptive plan input")
    payload_document = _object(_required(document, "payload"), "payload")
    payload = PayloadDescriptor(
        PayloadKind(_string(_required(payload_document, "kind"), "payload.kind")),
        _integer(_required(payload_document, "byte_count"), "payload.byte_count"),
    )

    measurement_documents = _array(_required(document, "measurements"), "measurements")
    if not 1 <= len(measurement_documents) <= _MAXIMUM_MEASUREMENTS:
        raise ValueError(f"measurements must contain 1..{_MAXIMUM_MEASUREMENTS} entries")
    measurements: dict[str, ChannelMeasurement] = {}
    for index, raw_measurement in enumerate(measurement_documents):
        measurement = _parse_measurement(raw_measurement, index=index)
        if measurement.candidate_id in measurements:
            raise ValueError("measurement candidate identifiers must be unique")
        measurements[measurement.candidate_id] = measurement

    constraints_document = _object(_required(document, "constraints"), "constraints")
    constraints = DecisionConstraints(
        now_unix=_integer(_required(constraints_document, "now_unix"), "constraints.now_unix"),
        confidence_z=_optional_float(constraints_document, "confidence_z", 1.96),
        maximum_measurement_age_seconds=_optional_integer(
            constraints_document,
            "maximum_measurement_age_seconds",
            7 * 24 * 60 * 60,
        ),
        allow_control_colors_in_payload=_optional_boolean(
            constraints_document, "allow_control_colors_in_payload", False
        ),
    )

    evidence_document = _object(document.get("activation_evidence", {}), "activation_evidence")
    evidence = {
        candidate_id: _parse_activation_evidence(candidate_id, raw_evidence)
        for candidate_id, raw_evidence in evidence_document.items()
    }
    return AdaptivePlanInput(payload, measurements, constraints, evidence)


def _parse_measurement(value: object, *, index: int) -> ChannelMeasurement:
    name = f"measurements[{index}]"
    document = _object(value, name)
    observation_documents = _array(_required(document, "observations"), f"{name}.observations")
    if not 2 <= len(observation_documents) <= _MAXIMUM_OBSERVATIONS:
        raise ValueError(f"{name}.observations must contain 2..{_MAXIMUM_OBSERVATIONS} entries")
    observations = tuple(
        _parse_observation(observation, name=f"{name}.observations[{observation_index}]")
        for observation_index, observation in enumerate(observation_documents)
    )
    return ChannelMeasurement(
        candidate_id=_string(_required(document, "candidate_id"), f"{name}.candidate_id"),
        channel_context_id=_string(
            _required(document, "channel_context_id"), f"{name}.channel_context_id"
        ),
        calibration_revision=_integer(
            _required(document, "calibration_revision"), f"{name}.calibration_revision"
        ),
        observations=observations,
        frame_trials=_integer(_required(document, "frame_trials"), f"{name}.frame_trials"),
        accepted_frames=_integer(_required(document, "accepted_frames"), f"{name}.accepted_frames"),
        symbol_trials=_integer(_required(document, "symbol_trials"), f"{name}.symbol_trials"),
        erased_symbols=_integer(_required(document, "erased_symbols"), f"{name}.erased_symbols"),
        measured_fps=_number(_required(document, "measured_fps"), f"{name}.measured_fps"),
        projected_pixels_per_cell=_number(
            _required(document, "projected_pixels_per_cell"),
            f"{name}.projected_pixels_per_cell",
        ),
        blur_sigma=_number(_required(document, "blur_sigma"), f"{name}.blur_sigma"),
        measured_at_unix=_integer(
            _required(document, "measured_at_unix"), f"{name}.measured_at_unix"
        ),
        expires_at_unix=_integer(_required(document, "expires_at_unix"), f"{name}.expires_at_unix"),
    )


def _parse_observation(value: object, *, name: str) -> ColorObservation:
    document = _object(value, name)
    mean_values = _numeric_vector(
        _required(document, "mean_rgb"), name=f"{name}.mean_rgb", length=3
    )
    mean = (mean_values[0], mean_values[1], mean_values[2])
    rows = _array(_required(document, "covariance_rgb"), f"{name}.covariance_rgb")
    if len(rows) != 3:
        raise ValueError(f"{name}.covariance_rgb must contain three rows")
    covariance = tuple(
        _numeric_vector(row, name=f"{name}.covariance_rgb[{index}]", length=3)
        for index, row in enumerate(rows)
    )
    covariance_rows = tuple((row[0], row[1], row[2]) for row in covariance)
    return ColorObservation(
        label=_string(_required(document, "label"), f"{name}.label"),
        mean_rgb=mean,
        covariance_rgb=(covariance_rows[0], covariance_rows[1], covariance_rows[2]),
        sample_count=_integer(_required(document, "sample_count"), f"{name}.sample_count"),
    )


def _parse_activation_evidence(candidate_id: str, value: object) -> ActivationEvidence:
    name = f"activation_evidence.{candidate_id}"
    document = _object(value, name)
    return ActivationEvidence(
        deterministic_vectors_passed=_optional_boolean(
            document, "deterministic_vectors_passed", False
        ),
        fault_injection_passed=_optional_boolean(document, "fault_injection_passed", False),
        downgrade_tests_passed=_optional_boolean(document, "downgrade_tests_passed", False),
        physical_matrix_passed=_optional_boolean(document, "physical_matrix_passed", False),
        baseline_throughput_beaten=_optional_boolean(document, "baseline_throughput_beaten", False),
        resource_limits_passed=_optional_boolean(document, "resource_limits_passed", False),
        independent_review_passed=_optional_boolean(document, "independent_review_passed", False),
    )


def _object(value: object, name: str) -> dict[str, object]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise ValueError(f"{name} must be a JSON object with string keys")
    return cast(dict[str, object], value)


def _array(value: object, name: str) -> list[object]:
    if not isinstance(value, list):
        raise ValueError(f"{name} must be a JSON array")
    return cast(list[object], value)


def _required(document: dict[str, object], key: str) -> object:
    if key not in document:
        raise ValueError(f"required field is missing: {key}")
    return document[key]


def _string(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    return value


def _integer(value: object, name: str) -> int:
    if type(value) is not int:
        raise ValueError(f"{name} must be an integer")
    return value


def _number(value: object, name: str) -> float:
    if type(value) not in (int, float):
        raise ValueError(f"{name} must be a number")
    return float(cast(float | int, value))


def _optional_integer(document: dict[str, object], key: str, default: int) -> int:
    value = document.get(key, default)
    return _integer(value, key)


def _optional_float(document: dict[str, object], key: str, default: float) -> float:
    value = document.get(key, default)
    return _number(value, key)


def _optional_boolean(document: dict[str, object], key: str, default: bool) -> bool:
    value = document.get(key, default)
    if type(value) is not bool:
        raise ValueError(f"{key} must be a boolean")
    return value


def _numeric_vector(value: object, *, name: str, length: int) -> tuple[float, ...]:
    values = _array(value, name)
    if len(values) != length:
        raise ValueError(f"{name} must contain exactly {length} values")
    return tuple(_number(item, f"{name}[{index}]") for index, item in enumerate(values))
