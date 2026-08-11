from __future__ import annotations

import hashlib
import zlib
from dataclasses import dataclass

import numpy as np

from dmoft.errors import (
    FrameDecodeError,
    FrameHeaderError,
    PayloadIntegrityError,
)
from dmoft.fec.inner import DMOFT_RS_240_200, decode_inner_fec, encode_inner_fec
from dmoft.optical.color import classify_colors
from dmoft.optical.image_io import Image, validate_image_dimensions
from dmoft.optical.layout import DMOFT_C4_R1_STATIC_LAYOUT, StaticFrameLayout
from dmoft.optical.static_frame import (
    DEFAULT_PIXELS_PER_MODULE,
    FINDER_ACCEPTANCE_SCORE,
    MIN_PIXELS_PER_MODULE,
    DecodeStatistics,
    _bimodal_threshold,
    _detect_frame_quadrilaterals,
    _estimate_global_palette,
    _estimate_tile_palette,
    _paint_color_core,
    _paint_module,
    _perspective_normalize,
    _render_border,
    _render_calibration_strip,
    _render_finders,
    _render_timing_markers,
    _sample_cell_gray,
    _sample_module_grid_rgb,
    _score_finders,
    _validate_and_normalize_input_image,
)
from dmoft.optical.symbols import pack_bytes_to_symbols, unpack_symbols_to_bytes
from dmoft.optical.transport_header import (
    TransportFrameHeader,
    decode_transport_header_bits,
    encode_transport_header_bits,
    transport_header_encoded_bit_count,
)
from dmoft.protocol import (
    DEFAULT_RESOURCE_LIMITS,
    OpticalProfile,
    ResourceLimits,
    optical_profile_for_code,
)


@dataclass(frozen=True, slots=True)
class TransportDecodeStatistics:
    optical: DecodeStatistics
    corrected_byte_count: int
    erased_byte_count: int
    inner_fec_block_count: int


@dataclass(frozen=True, slots=True)
class DecodedTransportFrame:
    payload: bytes
    header: TransportFrameHeader
    statistics: TransportDecodeStatistics


def render_transport_frame(
    payload: bytes,
    header: TransportFrameHeader,
    *,
    pixels_per_module: int = DEFAULT_PIXELS_PER_MODULE,
    layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> Image:
    """Render a C4-R1 frame with protected monochrome header and payload RS FEC."""

    if type(pixels_per_module) is not int or pixels_per_module < MIN_PIXELS_PER_MODULE:
        raise ValueError(f"pixels_per_module must be at least {MIN_PIXELS_PER_MODULE}")
    payload = bytes(payload)
    header.validate(layout=layout)
    optical_profile = optical_profile_for_code(header.color_profile)
    if len(payload) != header.payload_length:
        raise ValueError("payload length does not match the transport header")
    if zlib.crc32(payload) & 0xFFFFFFFF != header.payload_crc32:
        raise ValueError("payload CRC32 does not match the transport header")
    protected_payload = encode_inner_fec(
        payload,
        encoded_capacity=layout.payload_capacity_bytes_for(
            bits_per_symbol=optical_profile.colors.bits_per_cell,
            pilot_offsets=optical_profile.tile_pilot_offsets,
        ),
        profile=DMOFT_RS_240_200,
    )

    side_pixels = layout.total_modules * pixels_per_module
    validate_image_dimensions(
        side_pixels,
        side_pixels,
        limits=limits,
        name="rendered transport frame",
    )
    image = np.full((side_pixels, side_pixels, 3), 255, dtype=np.uint8)
    _render_border(image, pixels_per_module, layout)
    _render_finders(image, pixels_per_module, layout)
    _render_calibration_strip(image, pixels_per_module, layout, optical_profile)
    _render_transport_header(image, header, pixels_per_module, layout)
    _render_timing_markers(image, pixels_per_module, layout)
    _render_protected_payload(
        image,
        protected_payload,
        header,
        pixels_per_module,
        layout,
        optical_profile,
    )
    return image


def decode_transport_frame(
    image: Image,
    *,
    layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> DecodedTransportFrame:
    """Detect, calibrate, erasure-decode, and CRC-check one transport frame."""

    bgr = _validate_and_normalize_input_image(image, limits=limits)
    candidates = _detect_frame_quadrilaterals(bgr)
    errors: list[str] = []
    oriented: Image | None = None
    header: TransportFrameHeader | None = None
    rotation = 0
    finder_score = 0.0
    for quadrilateral in candidates:
        normalized = _perspective_normalize(
            bgr,
            quadrilateral,
            layout,
            limits=limits,
        )
        try:
            oriented, header, rotation, finder_score = _orient_and_decode_transport_header(
                normalized, layout
            )
            break
        except FrameHeaderError as error:
            errors.append(str(error))
    if oriented is None or header is None:
        detail = "; ".join(dict.fromkeys(errors))
        raise FrameHeaderError(
            f"no detected quadrilateral contains a valid DMOFT transport frame ({detail})"
        )

    optical_profile = optical_profile_for_code(header.color_profile)
    sampled_rgb = _sample_module_grid_rgb(oriented, layout)
    global_palette = _estimate_global_palette(sampled_rgb, layout, optical_profile)
    encoded_length = DMOFT_RS_240_200.encoded_length(header.payload_length)
    bits_per_symbol = optical_profile.colors.bits_per_cell
    encoded_bit_count = encoded_length * 8
    required_symbol_count = (encoded_bit_count + bits_per_symbol - 1) // bits_per_symbol
    decoded_symbols: list[int] = []
    confidences: list[float] = []
    erased_cell_positions: set[int] = set()

    for tile_column, tile_row in layout.iter_tiles():
        if len(decoded_symbols) >= required_symbol_count:
            break
        local_palette = _estimate_tile_palette(
            sampled_rgb,
            global_palette,
            tile_column,
            tile_row,
            layout,
            optical_profile,
        )
        remaining = required_symbol_count - len(decoded_symbols)
        coordinates = list(
            layout.iter_tile_data_cells(
                tile_column,
                tile_row,
                pilot_offsets=optical_profile.tile_pilot_offsets,
            )
        )[:remaining]
        observed = np.stack([sampled_rgb[y, x] for x, y in coordinates])
        soft = classify_colors(
            observed,
            local_palette,
            erasure_threshold=optical_profile.colors.erasure_threshold,
        )
        first_position = len(decoded_symbols)
        confidences.extend(float(value) for value in soft.confidences)
        erased_cell_positions.update(
            first_position + int(position) for position in np.flatnonzero(soft.erasure_mask)
        )
        decoded_symbols.extend(int(value) for value in soft.most_likely_symbols)

    if len(decoded_symbols) != required_symbol_count:
        raise FrameDecodeError("frame ended before the protected payload symbol count")
    encoded_payload = unpack_symbols_to_bytes(
        decoded_symbols,
        bits_per_symbol=bits_per_symbol,
        expected_length=encoded_length,
    )
    erased_byte_positions = _erased_byte_positions(
        erased_cell_positions,
        bits_per_symbol=bits_per_symbol,
        encoded_length=encoded_length,
    )
    decoded = decode_inner_fec(
        encoded_payload,
        payload_length=header.payload_length,
        erasure_positions=erased_byte_positions,
        profile=DMOFT_RS_240_200,
    )
    observed_crc32 = zlib.crc32(decoded.payload) & 0xFFFFFFFF
    if observed_crc32 != header.payload_crc32:
        raise PayloadIntegrityError(
            f"payload CRC32 mismatch: expected {header.payload_crc32:08x}, "
            f"observed {observed_crc32:08x}"
        )

    optical = DecodeStatistics(
        rotation_quarter_turns_ccw=rotation,
        finder_score=finder_score,
        mean_symbol_confidence=float(np.mean(confidences)) if confidences else 0.0,
        minimum_symbol_confidence=float(np.min(confidences)) if confidences else 0.0,
        erasure_count=len(erased_cell_positions),
        payload_symbol_count=required_symbol_count,
    )
    return DecodedTransportFrame(
        payload=decoded.payload,
        header=header,
        statistics=TransportDecodeStatistics(
            optical=optical,
            corrected_byte_count=decoded.corrected_symbol_count,
            erased_byte_count=len(erased_byte_positions),
            inner_fec_block_count=decoded.block_count,
        ),
    )


def _render_transport_header(
    image: Image,
    header: TransportFrameHeader,
    ppm: int,
    layout: StaticFrameLayout,
) -> None:
    bits = encode_transport_header_bits(header, layout=layout)
    for bit, (x, y) in zip(bits, layout.iter_header_blocks(), strict=True):
        value = 0 if bit else 255
        for y_offset in range(layout.header_bit_size_modules):
            for x_offset in range(layout.header_bit_size_modules):
                _paint_module(image, x + x_offset, y + y_offset, value, ppm, layout)


def _render_protected_payload(
    image: Image,
    protected_payload: bytes,
    header: TransportFrameHeader,
    ppm: int,
    layout: StaticFrameLayout,
    optical_profile: OpticalProfile,
) -> None:
    payload_symbols = pack_bytes_to_symbols(
        protected_payload,
        bits_per_symbol=optical_profile.colors.bits_per_cell,
    )
    filler_count = layout.data_symbol_capacity_for(optical_profile.tile_pilot_offsets) - len(
        payload_symbols
    )
    if filler_count < 0:
        raise ValueError("protected payload exceeds the selected optical profile")
    filler_bit_count = filler_count * optical_profile.colors.bits_per_cell
    filler_bytes = hashlib.shake_256(
        b"DMOFT-TRANSPORT-PADDING-v1\x00" + header.to_bytes(layout=layout) + protected_payload
    ).digest((filler_bit_count + 7) // 8)
    filler = pack_bytes_to_symbols(
        filler_bytes,
        bits_per_symbol=optical_profile.colors.bits_per_cell,
    )[:filler_count]
    symbols = payload_symbols + filler
    symbol_index = 0
    for tile_column, tile_row in layout.iter_tiles():
        for x, y, pilot_symbol in layout.iter_tile_pilots(
            tile_column,
            tile_row,
            pilot_offsets=optical_profile.tile_pilot_offsets,
        ):
            _paint_color_core(image, x, y, pilot_symbol, ppm, layout, optical_profile)
        for x, y in layout.iter_tile_data_cells(
            tile_column,
            tile_row,
            pilot_offsets=optical_profile.tile_pilot_offsets,
        ):
            _paint_color_core(
                image,
                x,
                y,
                symbols[symbol_index],
                ppm,
                layout,
                optical_profile,
            )
            symbol_index += 1


def _erased_byte_positions(
    erased_cell_positions: set[int],
    *,
    bits_per_symbol: int,
    encoded_length: int,
) -> set[int]:
    erased_bytes: set[int] = set()
    for position in erased_cell_positions:
        first_bit = position * bits_per_symbol
        final_bit = first_bit + bits_per_symbol - 1
        for byte_index in range(first_bit // 8, final_bit // 8 + 1):
            if byte_index < encoded_length:
                erased_bytes.add(byte_index)
    return erased_bytes


def _orient_and_decode_transport_header(
    normalized: Image,
    layout: StaticFrameLayout,
) -> tuple[Image, TransportFrameHeader, int, float]:
    errors: list[str] = []
    for rotation in range(4):
        oriented = np.ascontiguousarray(np.rot90(normalized, rotation))
        samples = _sample_transport_header_blocks(oriented, layout)
        try:
            threshold = _bimodal_threshold(samples)
            bits = tuple(1 if value <= threshold else 0 for value in samples)
            header = decode_transport_header_bits(bits, layout=layout)
        except FrameHeaderError as error:
            errors.append(str(error))
            continue
        finder_score = _score_finders(oriented, threshold, layout)
        if finder_score < FINDER_ACCEPTANCE_SCORE:
            errors.append(f"finder score {finder_score:.3f} is below threshold")
            continue
        return oriented, header, rotation, finder_score
    detail = "; ".join(dict.fromkeys(errors))
    raise FrameHeaderError(f"no orientation produced a valid transport header ({detail})")


def _sample_transport_header_blocks(
    image: Image,
    layout: StaticFrameLayout,
) -> list[float]:
    samples: list[float] = []
    for x, y in layout.iter_header_blocks():
        values = [
            _sample_cell_gray(image, x + x_offset, y + y_offset, layout)
            for y_offset in range(layout.header_bit_size_modules)
            for x_offset in range(layout.header_bit_size_modules)
        ]
        samples.append(float(np.mean(values)))
    if len(samples) != transport_header_encoded_bit_count():
        raise FrameHeaderError(
            "C4-R1 transport-header region has an invalid monochrome-block capacity"
        )
    return samples
