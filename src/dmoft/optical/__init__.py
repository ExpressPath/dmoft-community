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
from dmoft.optical.masking import (
    MaskScore,
    MaskWeights,
    apply_symbol_mask,
    remove_symbol_mask,
    select_symbol_mask,
)
from dmoft.optical.radix import (
    RadixBlockProfile,
    decode_radix_symbols_to_bytes,
    encode_bytes_to_radix_symbols,
    erased_radix_symbols_to_byte_positions,
)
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
    "MaskScore",
    "MaskWeights",
    "PaletteModel",
    "RadixBlockProfile",
    "SoftColorBatch",
    "SoftColorSymbol",
    "TransportDecodeStatistics",
    "TransportFrameHeader",
    "apply_symbol_mask",
    "classify_color",
    "classify_colors",
    "decode_radix_symbols_to_bytes",
    "decode_static_frame",
    "decode_transport_frame",
    "detect_frame_quadrilateral",
    "encode_bytes_to_radix_symbols",
    "erased_radix_symbols_to_byte_positions",
    "load_bounded_image",
    "pack_bytes_to_symbols",
    "remove_symbol_mask",
    "render_static_frame",
    "render_transport_frame",
    "select_symbol_mask",
    "unpack_symbols_to_bytes",
]
