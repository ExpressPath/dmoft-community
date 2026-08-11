from __future__ import annotations

import pytest

from dmoft.physical_benchmark import (
    DeviceDescriptor,
    DevicePlatform,
    ObservationLedger,
    PanelType,
    PhysicalBenchmarkObservation,
    PhysicalBenchmarkPlan,
    default_physical_conditions,
    summarize_observations,
)
from dmoft.protocol import ColorProfileCode


def _devices() -> tuple[DeviceDescriptor, ...]:
    return (
        DeviceDescriptor(
            device_id="iphone-display-a",
            manufacturer="Example",
            model="Phone A",
            platform=DevicePlatform.IPHONE,
            os_version="1",
            display_width_pixels=1170,
            display_height_pixels=2532,
            panel_type=PanelType.OLED,
            camera_description="wide camera",
        ),
        DeviceDescriptor(
            device_id="android-camera-b",
            manufacturer="Example",
            model="Phone B",
            platform=DevicePlatform.ANDROID,
            os_version="2",
            display_width_pixels=1080,
            display_height_pixels=2400,
            panel_type=PanelType.LCD,
            camera_description="main camera",
        ),
    )


def _observation(
    case_id: str, *, authenticated: bool = True, corruptions: int = 0
) -> PhysicalBenchmarkObservation:
    return PhysicalBenchmarkObservation(
        case_id=case_id,
        authenticated=authenticated,
        object_bytes=1024,
        authenticated_bytes=1024 if authenticated else 0,
        capture_time_seconds=2,
        reconstruction_time_seconds=0.5,
        transmitted_frames=20,
        accepted_frames=18,
        rejected_frames=1,
        dropped_frames=1,
        symbol_error_rate=0.01,
        erasure_rate=0.02,
        outer_fec_overhead=0.2,
        peak_cpu_percent=30,
        peak_memory_bytes=10_000_000,
        battery_delta_percent=-1,
        false_positive_detections=0,
        undetected_corruptions=corruptions,
    )


def test_default_conditions_cover_every_required_axis() -> None:
    conditions = default_physical_conditions()

    assert {item.distance_cm for item in conditions} == {15, 30, 60, 100, 150}
    assert {item.angle_degrees for item in conditions} == {0, 15, 30, 45}
    assert {item.screen_brightness_percent for item in conditions} == {25, 50, 75, 100}
    assert len(conditions) == len(set(conditions))


def test_plan_builds_deterministic_unique_cases() -> None:
    arguments = {
        "devices": _devices(),
        "device_pairs": (("iphone-display-a", "android-camera-b"),),
        "color_profiles": (ColorProfileCode.C4_R, ColorProfileCode.C8_F),
        "object_sizes": (1024,),
        "repeats": 2,
    }
    first = PhysicalBenchmarkPlan.build(**arguments)
    second = PhysicalBenchmarkPlan.build(**arguments)

    assert first == second
    assert len(first.cases) == len(default_physical_conditions()) * 4
    assert len({case.case_id for case in first.cases}) == len(first.cases)
    assert first.to_json() == second.to_json()


def test_ledger_rejects_unknown_and_duplicate_observations() -> None:
    plan = PhysicalBenchmarkPlan.build(
        devices=_devices(),
        device_pairs=(("iphone-display-a", "android-camera-b"),),
        object_sizes=(1024,),
        conditions=(default_physical_conditions()[0],),
    )
    ledger = ObservationLedger(plan)
    observation = _observation(plan.cases[0].case_id)

    ledger.add(observation)
    assert ledger.observations == (observation,)
    assert ledger.missing_case_ids == ()
    with pytest.raises(ValueError, match="already"):
        ledger.add(observation)
    with pytest.raises(ValueError, match="outside"):
        ledger.add(_observation("not-a-plan-case"))


def test_summary_counts_failed_authentication_as_zero_and_corruption_fails_gate() -> None:
    observations = (
        _observation("a"),
        _observation("b", authenticated=False),
        _observation("c", corruptions=1),
    )

    summary = summarize_observations(observations)

    assert summary.authentication_success_rate == 2 / 3
    assert summary.median_authenticated_throughput_bytes_per_second == 512
    assert summary.minimum_authenticated_throughput_bytes_per_second == 0
    assert not summary.safety_gate_passed
