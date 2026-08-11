from __future__ import annotations

import hashlib
import zlib
from dataclasses import dataclass
from typing import cast

import cv2
import numpy as np
from numpy.typing import NDArray

from dmoft.errors import (
    CalibrationError,
    FrameDecodeError,
    FrameHeaderError,
    FrameNotDetectedError,
    PayloadIntegrityError,
    UncorrectableFrameError,
)
from dmoft.optical.color import PaletteModel, classify_colors
from dmoft.optical.header import (
    StaticFrameHeader,
    decode_repeated_header_bits,
    encode_repeated_header_bits,
    header_encoded_bit_count,
)
from dmoft.optical.image_io import Image, validate_image_array, validate_image_dimensions
from dmoft.optical.layout import DMOFT_C4_R1_STATIC_LAYOUT, StaticFrameLayout
from dmoft.optical.symbols import pack_bytes_to_symbols, unpack_symbols_to_bytes
from dmoft.protocol import (
    DEFAULT_RESOURCE_LIMITS,
    DMOFT_C4_R1,
    OpticalProfile,
    ResourceLimits,
)

DEFAULT_PIXELS_PER_MODULE = 8
NORMALIZED_PIXELS_PER_MODULE = 6
MIN_PIXELS_PER_MODULE = 8
FINDER_ACCEPTANCE_SCORE = 0.88
PALETTE_COVARIANCE_FLOOR = 36.0
MINIMUM_PALETTE_SEPARATION = 24.0

FloatImage = NDArray[np.float64]


@dataclass(frozen=True, slots=True)
class DecodeStatistics:
    rotation_quarter_turns_ccw: int
    finder_score: float
    mean_symbol_confidence: float
    minimum_symbol_confidence: float
    erasure_count: int
    payload_symbol_count: int


@dataclass(frozen=True, slots=True)
class DecodedStaticFrame:
    payload: bytes
    header: StaticFrameHeader
    statistics: DecodeStatistics


def render_static_frame(
    payload: bytes,
    *,
    pixels_per_module: int = DEFAULT_PIXELS_PER_MODULE,
    layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> Image:
    """Render an unencrypted Phase 1 laboratory payload as a BGR image."""

    if type(pixels_per_module) is not int or pixels_per_module < MIN_PIXELS_PER_MODULE:
        raise ValueError(f"pixels_per_module must be at least {MIN_PIXELS_PER_MODULE}")
    payload = bytes(payload)
    header = StaticFrameHeader.for_payload(payload, layout=layout)
    side_pixels = layout.total_modules * pixels_per_module
    validate_image_dimensions(
        side_pixels,
        side_pixels,
        limits=limits,
        name="rendered static frame",
    )
    image = np.full((side_pixels, side_pixels, 3), 255, dtype=np.uint8)

    _render_border(image, pixels_per_module, layout)
    _render_finders(image, pixels_per_module, layout)
    _render_calibration_strip(image, pixels_per_module, layout)
    _render_header(image, header, pixels_per_module, layout)
    _render_timing_markers(image, pixels_per_module, layout)
    _render_payload(image, payload, pixels_per_module, layout)
    return image


def decode_static_frame(
    image: Image,
    *,
    layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> DecodedStaticFrame:
    """Detect and decode one Phase 1 static frame from a camera-style BGR image."""

    bgr = _validate_and_normalize_input_image(image, limits=limits)
    candidates = _detect_frame_quadrilaterals(bgr)
    candidate_errors: list[str] = []
    oriented: Image | None = None
    header: StaticFrameHeader | None = None
    rotation = 0
    finder_score = 0.0
    for quadrilateral in candidates:
        normalized = _perspective_normalize(bgr, quadrilateral, layout, limits=limits)
        try:
            oriented, header, rotation, finder_score = _orient_and_decode_header(normalized, layout)
            break
        except FrameHeaderError as error:
            candidate_errors.append(str(error))
    if oriented is None or header is None:
        detail = "; ".join(dict.fromkeys(candidate_errors))
        raise FrameHeaderError(f"no detected quadrilateral contains a valid DMOFT frame ({detail})")
    sampled_rgb = _sample_module_grid_rgb(oriented, layout)
    global_palette = _estimate_global_palette(sampled_rgb, layout)

    # For C4, two bits per cell means four symbols per byte.
    required_symbol_count = (header.payload_length * 8) // DMOFT_C4_R1.colors.bits_per_cell
    decoded_symbols: list[int] = []
    confidences: list[float] = []
    erasure_count = 0

    for tile_column, tile_row in layout.iter_tiles():
        if len(decoded_symbols) >= required_symbol_count:
            break
        local_palette = _estimate_tile_palette(
            sampled_rgb,
            global_palette,
            tile_column,
            tile_row,
            layout,
        )
        remaining = required_symbol_count - len(decoded_symbols)
        coordinates = list(layout.iter_tile_data_cells(tile_column, tile_row))[:remaining]
        observed = np.stack([sampled_rgb[y, x] for x, y in coordinates])
        soft_symbols = classify_colors(
            observed,
            local_palette,
            erasure_threshold=DMOFT_C4_R1.colors.erasure_threshold,
        )
        confidences.extend(float(value) for value in soft_symbols.confidences)
        erasure_count += int(np.count_nonzero(soft_symbols.erasure_mask))
        decoded_symbols.extend(int(value) for value in soft_symbols.most_likely_symbols)

    if len(decoded_symbols) != required_symbol_count:
        raise FrameDecodeError("frame ended before the declared payload symbol count")
    if erasure_count:
        raise UncorrectableFrameError(
            f"{erasure_count} of {required_symbol_count} payload symbols are erasures; "
            "Phase 1 has no inner FEC"
        )

    payload = unpack_symbols_to_bytes(
        decoded_symbols,
        bits_per_symbol=DMOFT_C4_R1.colors.bits_per_cell,
        expected_length=header.payload_length,
    )
    observed_crc32 = zlib.crc32(payload) & 0xFFFFFFFF
    if observed_crc32 != header.payload_crc32:
        raise PayloadIntegrityError(
            f"payload CRC32 mismatch: expected {header.payload_crc32:08x}, "
            f"observed {observed_crc32:08x}"
        )

    statistics = DecodeStatistics(
        rotation_quarter_turns_ccw=rotation,
        finder_score=finder_score,
        mean_symbol_confidence=float(np.mean(confidences)) if confidences else 0.0,
        minimum_symbol_confidence=float(np.min(confidences)) if confidences else 0.0,
        erasure_count=erasure_count,
        payload_symbol_count=required_symbol_count,
    )
    return DecodedStaticFrame(payload=payload, header=header, statistics=statistics)


def detect_frame_quadrilateral(
    image: Image,
    *,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> NDArray[np.float32]:
    """Return the ordered outer border corners as TL, TR, BR, BL."""

    bgr = _validate_and_normalize_input_image(image, limits=limits)
    return _detect_frame_quadrilaterals(bgr)[0]


def _detect_frame_quadrilaterals(image: Image) -> list[NDArray[np.float32]]:
    """Return plausible border quadrilaterals ordered by descending area."""

    if min(image.shape[:2]) < 64:
        raise FrameNotDetectedError("image is too small for frame detection")
    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    blurred = cv2.GaussianBlur(gray, (5, 5), 0)
    _, binary = cv2.threshold(blurred, 0, 255, cv2.THRESH_BINARY_INV | cv2.THRESH_OTSU)
    contours, _ = cv2.findContours(binary, cv2.RETR_LIST, cv2.CHAIN_APPROX_SIMPLE)
    image_area = float(image.shape[0] * image.shape[1])
    candidates: list[tuple[float, NDArray[np.float32]]] = []

    for contour in contours:
        area = abs(float(cv2.contourArea(contour)))
        if area < image_area * 0.05:
            continue
        perimeter = float(cv2.arcLength(contour, True))
        approximation = cv2.approxPolyDP(contour, 0.02 * perimeter, True)
        if len(approximation) != 4 or not cv2.isContourConvex(approximation):
            continue
        points = approximation.reshape(4, 2).astype(np.float32)
        try:
            ordered = _order_quadrilateral(points)
        except FrameNotDetectedError:
            continue
        side_lengths = [
            float(np.linalg.norm(ordered[(index + 1) % 4] - ordered[index])) for index in range(4)
        ]
        if min(side_lengths) < 32 or max(side_lengths) / min(side_lengths) > 4.0:
            continue
        candidates.append((area, ordered))

    if not candidates:
        raise FrameNotDetectedError("no plausible monochrome frame border was detected")
    candidates.sort(key=lambda candidate: candidate[0], reverse=True)
    return [quadrilateral for _, quadrilateral in candidates[:16]]


def _render_border(image: Image, ppm: int, layout: StaticFrameLayout) -> None:
    origin = layout.quiet_zone_modules * ppm
    active_pixels = layout.active_modules * ppm
    image[origin : origin + active_pixels, origin : origin + active_pixels] = 0
    image[
        origin + ppm : origin + active_pixels - ppm,
        origin + ppm : origin + active_pixels - ppm,
    ] = 255


def _render_finders(image: Image, ppm: int, layout: StaticFrameLayout) -> None:
    for origin_x, origin_y in layout.finder_origins:
        for local_y in range(layout.finder_size_modules):
            for local_x in range(layout.finder_size_modules):
                is_outer = local_x in (0, 6) or local_y in (0, 6)
                is_center = 2 <= local_x <= 4 and 2 <= local_y <= 4
                value = 0 if is_outer or is_center else 255
                _paint_module(image, origin_x + local_x, origin_y + local_y, value, ppm, layout)


def _render_calibration_strip(
    image: Image,
    ppm: int,
    layout: StaticFrameLayout,
    profile: OpticalProfile = DMOFT_C4_R1,
) -> None:
    for x, y, symbol in layout.iter_calibration_cells(profile.colors.states_per_cell):
        _paint_color_core(image, x, y, symbol, ppm, layout, profile)


def _render_header(
    image: Image,
    header: StaticFrameHeader,
    ppm: int,
    layout: StaticFrameLayout,
) -> None:
    encoded_bits = encode_repeated_header_bits(header)
    for index, (x, y) in enumerate(layout.iter_header_blocks()):
        bit = encoded_bits[index] if index < len(encoded_bits) else ((index * 3) ^ (index // 7)) & 1
        value = 0 if bit else 255
        for y_offset in range(layout.header_bit_size_modules):
            for x_offset in range(layout.header_bit_size_modules):
                _paint_module(image, x + x_offset, y + y_offset, value, ppm, layout)


def _render_timing_markers(image: Image, ppm: int, layout: StaticFrameLayout) -> None:
    for x in range(layout.data_x, layout.data_x + layout.data_width_cells):
        _paint_module(image, x, layout.timing_row, 0 if x % 2 == 0 else 255, ppm, layout)
    for y in range(layout.data_y, layout.data_y + layout.data_height_cells):
        _paint_module(image, layout.timing_column, y, 0 if y % 2 == 0 else 255, ppm, layout)


def _render_payload(image: Image, payload: bytes, ppm: int, layout: StaticFrameLayout) -> None:
    payload_symbols = pack_bytes_to_symbols(
        payload,
        bits_per_symbol=DMOFT_C4_R1.colors.bits_per_cell,
    )
    filler_symbol_count = layout.data_symbol_capacity - len(payload_symbols)
    filler_byte_count = (filler_symbol_count + 3) // 4
    filler_bytes = hashlib.shake_256(b"DMOFT-LAB-PADDING-v1\x00" + payload).digest(
        filler_byte_count
    )
    filler_symbols = pack_bytes_to_symbols(
        filler_bytes,
        bits_per_symbol=DMOFT_C4_R1.colors.bits_per_cell,
    )[:filler_symbol_count]
    all_symbols = payload_symbols + filler_symbols
    symbol_index = 0
    for tile_column, tile_row in layout.iter_tiles():
        for x, y, pilot_symbol in layout.iter_tile_pilots(tile_column, tile_row):
            _paint_color_core(image, x, y, pilot_symbol, ppm, layout)
        for x, y in layout.iter_tile_data_cells(tile_column, tile_row):
            _paint_color_core(image, x, y, all_symbols[symbol_index], ppm, layout)
            symbol_index += 1


def _paint_module(
    image: Image,
    active_x: int,
    active_y: int,
    value: int,
    ppm: int,
    layout: StaticFrameLayout,
) -> None:
    x = (layout.quiet_zone_modules + active_x) * ppm
    y = (layout.quiet_zone_modules + active_y) * ppm
    image[y : y + ppm, x : x + ppm] = value


def _paint_color_core(
    image: Image,
    active_x: int,
    active_y: int,
    symbol: int,
    ppm: int,
    layout: StaticFrameLayout,
    profile: OpticalProfile = DMOFT_C4_R1,
) -> None:
    if not 0 <= symbol < profile.colors.states_per_cell:
        raise ValueError("color symbol is outside the active palette")
    module_x = (layout.quiet_zone_modules + active_x) * ppm
    module_y = (layout.quiet_zone_modules + active_y) * ppm
    guard_red, guard_green, guard_blue = profile.colors.guard_rgb
    image[module_y : module_y + ppm, module_x : module_x + ppm] = (
        guard_blue,
        guard_green,
        guard_red,
    )
    core_pixels = _color_core_size(ppm, profile)
    inset = (ppm - core_pixels) // 2
    red, green, blue = profile.colors.palette_rgb[symbol]
    image[
        module_y + inset : module_y + inset + core_pixels,
        module_x + inset : module_x + inset + core_pixels,
    ] = (blue, green, red)


def _color_core_size(ppm: int, profile: OpticalProfile = DMOFT_C4_R1) -> int:
    ideal = ppm * profile.geometry.colored_core_ratio
    # A core with the same parity as the cell pitch leaves equal integer-width
    # guards. Reserve at least one pixel on each side at every supported scale.
    candidates = range(2 if ppm % 2 == 0 else 1, ppm - 1, 2)
    return min(candidates, key=lambda size: (abs(size - ideal), -size))


def _validate_and_normalize_input_image(
    image: Image,
    *,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> Image:
    return validate_image_array(image, limits=limits)


def _perspective_normalize(
    image: Image,
    quadrilateral: NDArray[np.float32],
    layout: StaticFrameLayout,
    *,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> Image:
    side = layout.active_modules * NORMALIZED_PIXELS_PER_MODULE
    validate_image_dimensions(
        side,
        side,
        limits=limits,
        name="normalized optical frame",
    )
    destination = np.array(
        [[0, 0], [side - 1, 0], [side - 1, side - 1], [0, side - 1]],
        dtype=np.float32,
    )
    transform = cv2.getPerspectiveTransform(quadrilateral, destination)
    return cast(
        Image,
        cv2.warpPerspective(
            image,
            transform,
            (side, side),
            flags=cv2.INTER_LINEAR,
            borderMode=cv2.BORDER_CONSTANT,
            borderValue=(255, 255, 255),
        ),
    )


def _orient_and_decode_header(
    normalized: Image,
    layout: StaticFrameLayout,
) -> tuple[Image, StaticFrameHeader, int, float]:
    errors: list[str] = []
    for rotation in range(4):
        oriented = np.ascontiguousarray(np.rot90(normalized, rotation))
        try:
            samples = _sample_header_blocks(oriented, layout)
            threshold = _bimodal_threshold(samples)
            bits = tuple(1 if value <= threshold else 0 for value in samples)
            header = decode_repeated_header_bits(bits)
        except FrameHeaderError as error:
            errors.append(str(error))
            continue
        finder_score = _score_finders(oriented, threshold, layout)
        if finder_score < FINDER_ACCEPTANCE_SCORE:
            errors.append(f"finder score {finder_score:.3f} is below threshold")
            continue
        return oriented, header, rotation, finder_score
    detail = "; ".join(dict.fromkeys(errors))
    raise FrameHeaderError(f"no orientation produced a valid header ({detail})")


def _sample_header_blocks(image: Image, layout: StaticFrameLayout) -> list[float]:
    samples: list[float] = []
    for index, (x, y) in enumerate(layout.iter_header_blocks()):
        if index >= header_encoded_bit_count():
            break
        block_samples = [
            _sample_cell_gray(image, x + x_offset, y + y_offset, layout)
            for y_offset in range(layout.header_bit_size_modules)
            for x_offset in range(layout.header_bit_size_modules)
        ]
        samples.append(float(np.mean(block_samples)))
    return samples


def _score_finders(image: Image, threshold: float, layout: StaticFrameLayout) -> float:
    matches = 0
    total = 0
    for origin_x, origin_y in layout.finder_origins:
        for local_y in range(layout.finder_size_modules):
            for local_x in range(layout.finder_size_modules):
                is_outer = local_x in (0, 6) or local_y in (0, 6)
                is_center = 2 <= local_x <= 4 and 2 <= local_y <= 4
                expected_black = is_outer or is_center
                observed_black = (
                    _sample_cell_gray(image, origin_x + local_x, origin_y + local_y, layout)
                    <= threshold
                )
                matches += int(observed_black == expected_black)
                total += 1
    return matches / total


def _estimate_global_palette(
    sampled_rgb: FloatImage,
    layout: StaticFrameLayout,
    profile: OpticalProfile = DMOFT_C4_R1,
) -> PaletteModel:
    observed_by_symbol: list[list[NDArray[np.float64]]] = [
        [] for _ in range(profile.colors.states_per_cell)
    ]
    for x, y, symbol in layout.iter_calibration_cells(profile.colors.states_per_cell):
        observed_by_symbol[symbol].append(sampled_rgb[y, x])

    means = np.array(
        [np.mean(np.stack(samples), axis=0) for samples in observed_by_symbol],
        dtype=np.float64,
    )
    inverse_covariances: list[NDArray[np.float64]] = []
    for samples in observed_by_symbol:
        sample_matrix = np.stack(samples)
        covariance = np.asarray(np.cov(sample_matrix, rowvar=False), dtype=np.float64)
        covariance = (covariance + covariance.T) / 2
        covariance += np.eye(3, dtype=np.float64) * PALETTE_COVARIANCE_FLOOR
        inverse_covariances.append(np.asarray(np.linalg.pinv(covariance), dtype=np.float64))

    for first in range(len(means)):
        for second in range(first + 1, len(means)):
            separation = float(np.linalg.norm(means[first] - means[second]))
            if separation < MINIMUM_PALETTE_SEPARATION:
                raise CalibrationError(
                    f"observed palette states {first} and {second} are separated by only "
                    f"{separation:.2f} RGB units"
                )
    return PaletteModel(means=means, inverse_covariances=np.stack(inverse_covariances))


def _estimate_tile_palette(
    sampled_rgb: FloatImage,
    global_palette: PaletteModel,
    tile_column: int,
    tile_row: int,
    layout: StaticFrameLayout,
    profile: OpticalProfile = DMOFT_C4_R1,
) -> PaletteModel:
    pilots = np.empty_like(global_palette.means)
    for x, y, symbol in layout.iter_tile_pilots(
        tile_column,
        tile_row,
        pilot_offsets=profile.tile_pilot_offsets,
    ):
        pilots[symbol] = sampled_rgb[y, x]
    shared_shift = np.mean(pilots - global_palette.means, axis=0)
    globally_shifted = global_palette.means + shared_shift
    local_means = (0.65 * pilots) + (0.35 * globally_shifted)
    return PaletteModel(
        means=np.asarray(local_means, dtype=np.float64),
        inverse_covariances=global_palette.inverse_covariances,
    )


def _sample_module_grid_rgb(image: Image, layout: StaticFrameLayout) -> FloatImage:
    if image.shape[0] != image.shape[1] or image.shape[0] % layout.active_modules:
        raise FrameDecodeError("normalized frame does not align to the logical module grid")
    ppm = image.shape[0] // layout.active_modules
    sample_pixels = max(1, round(ppm * 0.50))
    start = (ppm - sample_pixels) // 2
    end = start + sample_pixels
    modules = image.reshape(layout.active_modules, ppm, layout.active_modules, ppm, 3)
    sampled_bgr = np.mean(modules[:, start:end, :, start:end, :], axis=(1, 3))
    return np.asarray(sampled_bgr[:, :, ::-1], dtype=np.float64)


def _sample_cell_gray(
    image: Image,
    active_x: int,
    active_y: int,
    layout: StaticFrameLayout,
) -> float:
    patch = _cell_center_patch(image, active_x, active_y, layout, sample_ratio=0.50)
    gray = cv2.cvtColor(patch, cv2.COLOR_BGR2GRAY)
    return float(np.mean(gray))


def _cell_center_patch(
    image: Image,
    active_x: int,
    active_y: int,
    layout: StaticFrameLayout,
    *,
    sample_ratio: float,
) -> Image:
    scale_x = image.shape[1] / layout.active_modules
    scale_y = image.shape[0] / layout.active_modules
    center_x = (active_x + 0.5) * scale_x
    center_y = (active_y + 0.5) * scale_y
    half_width = max(0.5, scale_x * sample_ratio / 2)
    half_height = max(0.5, scale_y * sample_ratio / 2)
    x_start = max(0, int(np.floor(center_x - half_width)))
    x_end = min(image.shape[1], int(np.ceil(center_x + half_width)))
    y_start = max(0, int(np.floor(center_y - half_height)))
    y_end = min(image.shape[0], int(np.ceil(center_y + half_height)))
    return image[y_start:y_end, x_start:x_end]


def _bimodal_threshold(samples: list[float]) -> float:
    values = np.asarray(samples, dtype=np.float64)
    dark_reference = float(np.percentile(values, 10))
    light_reference = float(np.percentile(values, 90))
    if light_reference - dark_reference < 40:
        raise FrameHeaderError("monochrome header contrast is too low")
    return (dark_reference + light_reference) / 2


def _order_quadrilateral(points: NDArray[np.float32]) -> NDArray[np.float32]:
    sums = points.sum(axis=1)
    differences = np.diff(points, axis=1).reshape(-1)
    ordered = np.array(
        [
            points[int(np.argmin(sums))],
            points[int(np.argmin(differences))],
            points[int(np.argmax(sums))],
            points[int(np.argmax(differences))],
        ],
        dtype=np.float32,
    )
    if len(np.unique(ordered, axis=0)) != 4:
        raise FrameNotDetectedError("detected border corners are geometrically ambiguous")
    return ordered
