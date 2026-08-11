from __future__ import annotations

import hashlib
import json
import statistics
from dataclasses import asdict, dataclass
from enum import StrEnum
from pathlib import Path
from typing import Protocol

from dmoft.protocol import ColorProfileCode

PHYSICAL_BENCHMARK_SCHEMA = "DMOFT-PHYSICAL-BENCHMARK-1"
_MAXIMUM_PLAN_BYTES = 16 * 1024 * 1024


class DevicePlatform(StrEnum):
    IPHONE = "iphone"
    ANDROID = "android"
    LAPTOP = "laptop"


class PanelType(StrEnum):
    OLED = "oled"
    LCD = "lcd"
    UNKNOWN = "unknown"


class Lighting(StrEnum):
    BRIGHT_INDOOR = "bright-indoor"
    DIM = "dim"


class Reflection(StrEnum):
    NONE = "none"
    DIRECT = "direct"


class Motion(StrEnum):
    FIXED = "fixed"
    HANDHELD = "handheld"


class ExposureMode(StrEnum):
    AUTO = "auto"
    LOCKED = "locked"


@dataclass(frozen=True, slots=True)
class DeviceDescriptor:
    device_id: str
    manufacturer: str
    model: str
    platform: DevicePlatform
    os_version: str
    display_width_pixels: int
    display_height_pixels: int
    panel_type: PanelType
    camera_description: str

    def __post_init__(self) -> None:
        for name in ("device_id", "manufacturer", "model", "os_version"):
            if not getattr(self, name):
                raise ValueError(f"{name} is required")
        if self.display_width_pixels <= 0 or self.display_height_pixels <= 0:
            raise ValueError("display dimensions must be positive")


@dataclass(frozen=True, slots=True)
class PhysicalCondition:
    distance_cm: int = 30
    angle_degrees: int = 0
    lighting: Lighting = Lighting.BRIGHT_INDOOR
    reflection: Reflection = Reflection.NONE
    motion: Motion = Motion.FIXED
    screen_brightness_percent: int = 75
    exposure_mode: ExposureMode = ExposureMode.AUTO

    def __post_init__(self) -> None:
        if not 15 <= self.distance_cm <= 150:
            raise ValueError("distance must be in 15..150 cm")
        if not 0 <= self.angle_degrees <= 45:
            raise ValueError("angle must be in 0..45 degrees")
        if not 1 <= self.screen_brightness_percent <= 100:
            raise ValueError("screen brightness must be in 1..100 percent")


@dataclass(frozen=True, slots=True)
class PhysicalBenchmarkCase:
    case_id: str
    sender_device_id: str
    receiver_device_id: str
    color_profile: ColorProfileCode
    object_size_bytes: int
    frame_rate: int
    pixels_per_module: int
    repeat_index: int
    condition: PhysicalCondition

    def __post_init__(self) -> None:
        if not self.case_id:
            raise ValueError("case ID is required")
        if self.sender_device_id == self.receiver_device_id:
            raise ValueError("sender and receiver IDs must identify different device instances")
        if self.object_size_bytes <= 0:
            raise ValueError("object size must be positive")
        if not 1 <= self.frame_rate <= 60:
            raise ValueError("frame rate must be in 1..60")
        if self.pixels_per_module < 8:
            raise ValueError("pixels per module must be at least eight")
        if self.repeat_index < 0:
            raise ValueError("repeat index cannot be negative")


@dataclass(frozen=True, slots=True)
class PhysicalBenchmarkPlan:
    devices: tuple[DeviceDescriptor, ...]
    cases: tuple[PhysicalBenchmarkCase, ...]
    schema: str = PHYSICAL_BENCHMARK_SCHEMA

    def __post_init__(self) -> None:
        if self.schema != PHYSICAL_BENCHMARK_SCHEMA:
            raise ValueError("unknown physical benchmark schema")
        device_ids = [device.device_id for device in self.devices]
        if len(set(device_ids)) != len(device_ids):
            raise ValueError("device IDs must be unique")
        case_ids = [case.case_id for case in self.cases]
        if len(set(case_ids)) != len(case_ids):
            raise ValueError("case IDs must be unique")
        known_devices = set(device_ids)
        if any(
            case.sender_device_id not in known_devices
            or case.receiver_device_id not in known_devices
            for case in self.cases
        ):
            raise ValueError("benchmark case references an unknown device")

    @classmethod
    def build(
        cls,
        *,
        devices: tuple[DeviceDescriptor, ...],
        device_pairs: tuple[tuple[str, str], ...],
        color_profiles: tuple[ColorProfileCode, ...] = (ColorProfileCode.C4_R,),
        object_sizes: tuple[int, ...] = (10 * 1024, 100 * 1024, 1024 * 1024),
        conditions: tuple[PhysicalCondition, ...] | None = None,
        frame_rate: int = 10,
        pixels_per_module: int = 8,
        repeats: int = 1,
    ) -> PhysicalBenchmarkPlan:
        if not device_pairs:
            raise ValueError("at least one device pair is required")
        if not color_profiles:
            raise ValueError("at least one color profile is required")
        if not object_sizes or any(size <= 0 for size in object_sizes):
            raise ValueError("object sizes must be positive")
        if repeats <= 0:
            raise ValueError("repeat count must be positive")
        selected_conditions = conditions or default_physical_conditions()
        cases: list[PhysicalBenchmarkCase] = []
        for sender_id, receiver_id in device_pairs:
            for color_profile in color_profiles:
                for object_size in object_sizes:
                    for condition in selected_conditions:
                        for repeat_index in range(repeats):
                            case_id = _case_id(
                                sender_id,
                                receiver_id,
                                color_profile,
                                object_size,
                                frame_rate,
                                pixels_per_module,
                                repeat_index,
                                condition,
                            )
                            cases.append(
                                PhysicalBenchmarkCase(
                                    case_id=case_id,
                                    sender_device_id=sender_id,
                                    receiver_device_id=receiver_id,
                                    color_profile=color_profile,
                                    object_size_bytes=object_size,
                                    frame_rate=frame_rate,
                                    pixels_per_module=pixels_per_module,
                                    repeat_index=repeat_index,
                                    condition=condition,
                                )
                            )
        return cls(devices=devices, cases=tuple(cases))

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True, slots=True)
class PhysicalBenchmarkObservation:
    case_id: str
    authenticated: bool
    object_bytes: int
    authenticated_bytes: int
    capture_time_seconds: float
    reconstruction_time_seconds: float
    transmitted_frames: int
    accepted_frames: int
    rejected_frames: int
    dropped_frames: int
    symbol_error_rate: float
    erasure_rate: float
    outer_fec_overhead: float
    peak_cpu_percent: float
    peak_memory_bytes: int
    battery_delta_percent: float
    false_positive_detections: int
    undetected_corruptions: int

    def __post_init__(self) -> None:
        if not self.case_id:
            raise ValueError("case ID is required")
        for field_name in (
            "object_bytes",
            "authenticated_bytes",
            "transmitted_frames",
            "accepted_frames",
            "rejected_frames",
            "dropped_frames",
            "peak_memory_bytes",
            "false_positive_detections",
            "undetected_corruptions",
        ):
            if getattr(self, field_name) < 0:
                raise ValueError(f"{field_name} cannot be negative")
        if self.object_bytes == 0:
            raise ValueError("benchmark object size must be positive")
        if self.authenticated_bytes > self.object_bytes:
            raise ValueError("authenticated byte count exceeds the benchmark object")
        if self.transmitted_frames == 0 or self.dropped_frames > self.transmitted_frames:
            raise ValueError("transmitted and dropped frame counts are invalid")
        if self.capture_time_seconds <= 0 or self.reconstruction_time_seconds < 0:
            raise ValueError("benchmark timing values are invalid")
        for field_name in ("symbol_error_rate", "erasure_rate"):
            if not 0 <= getattr(self, field_name) <= 1:
                raise ValueError(f"{field_name} must be in 0..1")
        if self.outer_fec_overhead < 0:
            raise ValueError("outer FEC overhead cannot be negative")
        if not 0 <= self.peak_cpu_percent <= 100:
            raise ValueError("peak CPU percent must be in 0..100")
        if not -100 <= self.battery_delta_percent <= 100:
            raise ValueError("battery delta must be in -100..100")
        if self.authenticated:
            if self.authenticated_bytes != self.object_bytes:
                raise ValueError("authenticated observation must count the complete object")
        elif self.authenticated_bytes != 0:
            raise ValueError("failed authentication must contribute zero bytes")
        if self.accepted_frames + self.rejected_frames > (
            self.transmitted_frames - self.dropped_frames
        ):
            raise ValueError("frame counters are inconsistent")

    @property
    def authenticated_throughput_bytes_per_second(self) -> float:
        return self.authenticated_bytes / self.capture_time_seconds


class PhysicalCaptureAdapter(Protocol):
    def run_case(self, case: PhysicalBenchmarkCase) -> PhysicalBenchmarkObservation:
        """Capture one real-device case without returning frame or plaintext data."""


class ObservationLedger:
    def __init__(self, plan: PhysicalBenchmarkPlan) -> None:
        self.plan = plan
        self._case_ids = {case.case_id for case in plan.cases}
        self._observations: dict[str, PhysicalBenchmarkObservation] = {}

    @property
    def observations(self) -> tuple[PhysicalBenchmarkObservation, ...]:
        return tuple(
            self._observations[case.case_id]
            for case in self.plan.cases
            if case.case_id in self._observations
        )

    @property
    def missing_case_ids(self) -> tuple[str, ...]:
        return tuple(
            case.case_id for case in self.plan.cases if case.case_id not in self._observations
        )

    def add(self, observation: PhysicalBenchmarkObservation) -> None:
        if observation.case_id not in self._case_ids:
            raise ValueError("observation references a case outside the benchmark plan")
        if observation.case_id in self._observations:
            raise ValueError("benchmark case already has an observation")
        self._observations[observation.case_id] = observation


@dataclass(frozen=True, slots=True)
class PhysicalBenchmarkSummary:
    observation_count: int
    authentication_success_rate: float
    median_authenticated_throughput_bytes_per_second: float
    minimum_authenticated_throughput_bytes_per_second: float
    total_false_positive_detections: int
    total_undetected_corruptions: int
    safety_gate_passed: bool


def summarize_observations(
    observations: tuple[PhysicalBenchmarkObservation, ...],
) -> PhysicalBenchmarkSummary:
    if not observations:
        raise ValueError("at least one observation is required")
    throughputs = [item.authenticated_throughput_bytes_per_second for item in observations]
    corruption_count = sum(item.undetected_corruptions for item in observations)
    return PhysicalBenchmarkSummary(
        observation_count=len(observations),
        authentication_success_rate=sum(item.authenticated for item in observations)
        / len(observations),
        median_authenticated_throughput_bytes_per_second=statistics.median(throughputs),
        minimum_authenticated_throughput_bytes_per_second=min(throughputs),
        total_false_positive_detections=sum(
            item.false_positive_detections for item in observations
        ),
        total_undetected_corruptions=corruption_count,
        safety_gate_passed=corruption_count == 0,
    )


def default_physical_conditions() -> tuple[PhysicalCondition, ...]:
    baseline = PhysicalCondition()
    candidates = [baseline]
    candidates.extend(PhysicalCondition(distance_cm=value) for value in (15, 60, 100, 150))
    candidates.extend(PhysicalCondition(angle_degrees=value) for value in (15, 30, 45))
    candidates.extend(
        (
            PhysicalCondition(lighting=Lighting.DIM),
            PhysicalCondition(reflection=Reflection.DIRECT),
            PhysicalCondition(motion=Motion.HANDHELD),
            PhysicalCondition(screen_brightness_percent=25),
            PhysicalCondition(screen_brightness_percent=50),
            PhysicalCondition(screen_brightness_percent=100),
            PhysicalCondition(exposure_mode=ExposureMode.LOCKED),
        )
    )
    return tuple(candidates)


def write_plan(path: Path, plan: PhysicalBenchmarkPlan) -> None:
    encoded = plan.to_json().encode("utf-8")
    if len(encoded) > _MAXIMUM_PLAN_BYTES:
        raise ValueError("physical benchmark plan exceeds the serialization limit")
    path.write_bytes(encoded)


def _case_id(
    sender_id: str,
    receiver_id: str,
    color_profile: ColorProfileCode,
    object_size: int,
    frame_rate: int,
    pixels_per_module: int,
    repeat_index: int,
    condition: PhysicalCondition,
) -> str:
    document = {
        "sender": sender_id,
        "receiver": receiver_id,
        "profile": int(color_profile),
        "object_size": object_size,
        "frame_rate": frame_rate,
        "pixels_per_module": pixels_per_module,
        "repeat": repeat_index,
        "condition": asdict(condition),
    }
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()[:24]
