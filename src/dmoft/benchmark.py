from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass
from typing import cast

import cv2
import numpy as np

from dmoft.errors import FountainDecodeError, FrameDecodeError
from dmoft.optical.image_io import Image
from dmoft.optical.transport_frame import decode_transport_frame
from dmoft.protocol import DEFAULT_RESOURCE_LIMITS, ResourceLimits
from dmoft.transfer import DynamicTransferGenerator, DynamicTransferReceiver


@dataclass(frozen=True, slots=True)
class SyntheticChannel:
    name: str = "baseline"
    brightness_gain: float = 1.0
    additive_brightness: float = 0.0
    gaussian_noise_sigma: float = 0.0
    blur_sigma: float = 0.0
    downscale: float = 1.0
    rotation_quarter_turns: int = 0
    drop_every_nth_frame: int | None = None

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("channel name is required")
        if not 0.1 <= self.brightness_gain <= 2.0:
            raise ValueError("brightness gain is outside 0.1..2.0")
        if not -255 <= self.additive_brightness <= 255:
            raise ValueError("additive brightness is outside -255..255")
        if not 0 <= self.gaussian_noise_sigma <= 100:
            raise ValueError("noise sigma is outside 0..100")
        if not 0 <= self.blur_sigma <= 10:
            raise ValueError("blur sigma is outside 0..10")
        if not 0.25 <= self.downscale <= 1.0:
            raise ValueError("downscale is outside 0.25..1.0")
        if self.drop_every_nth_frame is not None and self.drop_every_nth_frame < 2:
            raise ValueError("drop interval must be at least two")


@dataclass(frozen=True, slots=True)
class BenchmarkResult:
    channel: str
    object_bytes: int
    authenticated_bytes: int
    transmitted_frames: int
    captured_frames: int
    accepted_frames: int
    rejected_frames: int
    dropped_frames: int
    transmitted_symbols: int
    independent_symbols: int
    corrected_inner_bytes: int
    erased_color_cells: int
    capture_time_seconds: float
    processing_time_seconds: float
    authenticated_throughput_bytes_per_second: float
    accepted_frame_ratio: float
    frame_loss_rate: float
    outer_fec_overhead: float
    authentication_succeeded: bool

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def run_synthetic_benchmark(
    encrypted_object: bytes,
    *,
    session_id: bytes,
    authenticator: Callable[[bytes], bool],
    channel: SyntheticChannel | None = None,
    frame_rate: int = 10,
    pixels_per_module: int = 8,
    maximum_frames: int = 1000,
    random_seed: int = 1,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> BenchmarkResult:
    """Measure authenticated useful throughput through a deterministic synthetic channel."""

    if not encrypted_object:
        raise ValueError("benchmark object must not be empty")
    if not 1 <= frame_rate <= 60:
        raise ValueError("frame rate must be in 1..60")
    if maximum_frames <= 0:
        raise ValueError("maximum_frames must be positive")
    if channel is None:
        channel = SyntheticChannel()
    generator = DynamicTransferGenerator(
        encrypted_object,
        session_id=session_id,
        limits=limits,
    )
    receiver = DynamicTransferReceiver(expected_session_id=session_id, limits=limits)
    random_generator = np.random.default_rng(random_seed)
    transmitted_frames = captured_frames = accepted_frames = rejected_frames = 0
    dropped_frames = transmitted_symbols = corrected_bytes = erased_cells = 0
    processing_start = time.perf_counter()

    while transmitted_frames < maximum_frames and not receiver.can_recover_object:
        packet = generator.next_packet()
        transmitted_frames += 1
        transmitted_symbols += packet.header.payload_symbol_count
        if (
            channel.drop_every_nth_frame is not None
            and transmitted_frames % channel.drop_every_nth_frame == 0
        ):
            dropped_frames += 1
            continue
        captured_frames += 1
        image = packet.render(pixels_per_module=pixels_per_module, limits=limits)
        observed = apply_synthetic_channel(image, channel, random_generator=random_generator)
        try:
            decoded = decode_transport_frame(observed, limits=limits)
            receiver.add_decoded_frame(decoded)
        except (FrameDecodeError, FountainDecodeError):
            rejected_frames += 1
            continue
        accepted_frames += 1
        corrected_bytes += decoded.statistics.corrected_byte_count
        erased_cells += decoded.statistics.optical.erasure_count

    processing_seconds = time.perf_counter() - processing_start
    authentication_succeeded = False
    if receiver.can_recover_object:
        authentication_succeeded = bool(authenticator(receiver.reconstruct()))
    authenticated_bytes = len(encrypted_object) if authentication_succeeded else 0
    capture_seconds = transmitted_frames / frame_rate
    total_source_symbols = (
        len(encrypted_object) + generator.encoder.profile.symbol_size - 1
    ) // generator.encoder.profile.symbol_size
    return BenchmarkResult(
        channel=channel.name,
        object_bytes=len(encrypted_object),
        authenticated_bytes=authenticated_bytes,
        transmitted_frames=transmitted_frames,
        captured_frames=captured_frames,
        accepted_frames=accepted_frames,
        rejected_frames=rejected_frames,
        dropped_frames=dropped_frames,
        transmitted_symbols=transmitted_symbols,
        independent_symbols=receiver.accepted_symbol_count,
        corrected_inner_bytes=corrected_bytes,
        erased_color_cells=erased_cells,
        capture_time_seconds=capture_seconds,
        processing_time_seconds=processing_seconds,
        authenticated_throughput_bytes_per_second=(
            authenticated_bytes / capture_seconds if capture_seconds else 0.0
        ),
        accepted_frame_ratio=(accepted_frames / captured_frames if captured_frames else 0.0),
        frame_loss_rate=(dropped_frames / transmitted_frames if transmitted_frames else 0.0),
        outer_fec_overhead=(transmitted_symbols / total_source_symbols) - 1.0,
        authentication_succeeded=authentication_succeeded,
    )


def run_benchmark_matrix(
    encrypted_object: bytes,
    *,
    session_id: bytes,
    authenticator: Callable[[bytes], bool],
    channels: Iterable[SyntheticChannel],
    frame_rate: int = 10,
    pixels_per_module: int = 8,
    maximum_frames: int = 1000,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> list[BenchmarkResult]:
    return [
        run_synthetic_benchmark(
            encrypted_object,
            session_id=session_id,
            authenticator=authenticator,
            channel=channel,
            frame_rate=frame_rate,
            pixels_per_module=pixels_per_module,
            maximum_frames=maximum_frames,
            random_seed=index + 1,
            limits=limits,
        )
        for index, channel in enumerate(channels)
    ]


def apply_synthetic_channel(
    image: Image,
    channel: SyntheticChannel,
    *,
    random_generator: np.random.Generator,
) -> Image:
    observed = image.astype(np.float64)
    observed = (observed * channel.brightness_gain) + channel.additive_brightness
    if channel.gaussian_noise_sigma:
        observed += random_generator.normal(0, channel.gaussian_noise_sigma, observed.shape)
    observed_uint8 = np.clip(observed, 0, 255).astype(np.uint8)
    if channel.blur_sigma:
        observed_uint8 = cast(
            Image,
            cv2.GaussianBlur(observed_uint8, (0, 0), channel.blur_sigma),
        )
    if channel.downscale != 1.0:
        observed_uint8 = cast(
            Image,
            cv2.resize(
                observed_uint8,
                None,
                fx=channel.downscale,
                fy=channel.downscale,
                interpolation=cv2.INTER_AREA,
            ),
        )
    if channel.rotation_quarter_turns:
        observed_uint8 = np.ascontiguousarray(
            np.rot90(observed_uint8, channel.rotation_quarter_turns % 4)
        )
    return observed_uint8
