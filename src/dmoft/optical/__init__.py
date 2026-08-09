"""Optical encoding and confidence-aware decoding primitives."""

from dmoft.optical.color import (
    ERASURE,
    PaletteModel,
    SoftColorBatch,
    SoftColorSymbol,
    classify_color,
    classify_colors,
)
from dmoft.optical.image_io import JPEG, PNG, ImageFormat, load_bounded_image
from dmoft.optical.static_frame import (
    DecodedStaticFrame,
    DecodeStatistics,
    decode_static_frame,
    detect_frame_quadrilateral,
    render_static_frame,
)
from dmoft.optical.symbols import pack_bytes_to_symbols, unpack_symbols_to_bytes
from dmoft.optical.transport_frame import (
    DecodedTransportFrame,
    TransportDecodeStatistics,
    decode_transport_frame,
    render_transport_frame,
)
from dmoft.optical.transport_header import TransportFrameHeader

__all__ = [
    "ERASURE",
    "JPEG",
    "PNG",
    "DecodeStatistics",
    "DecodedStaticFrame",
    "DecodedTransportFrame",
    "ImageFormat",
    "PaletteModel",
    "SoftColorBatch",
    "SoftColorSymbol",
    "TransportDecodeStatistics",
    "TransportFrameHeader",
    "classify_color",
    "classify_colors",
    "decode_static_frame",
    "decode_transport_frame",
    "detect_frame_quadrilateral",
    "load_bounded_image",
    "pack_bytes_to_symbols",
    "render_static_frame",
    "render_transport_frame",
    "unpack_symbols_to_bytes",
]
