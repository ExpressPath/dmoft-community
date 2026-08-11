from __future__ import annotations

import struct
import zlib
from collections.abc import Collection
from dataclasses import dataclass

from dmoft.errors import FrameHeaderError, UncorrectableFrameError
from dmoft.fec.inner import (
    DMOFT_RS_240_200,
    ReedSolomonProfile,
    decode_inner_fec,
    encode_inner_fec,
)
from dmoft.optical.layout import DMOFT_C4_R1_STATIC_LAYOUT, StaticFrameLayout
from dmoft.protocol import (
    PROTOCOL_MAGIC,
    PROTOCOL_MAJOR,
    PROTOCOL_MINOR,
    ColorProfileCode,
    FrameType,
    GeometryProfileId,
    InnerFecId,
    OuterFecId,
    TransferMode,
    optical_profile_for_code,
)

# Sixty protected bytes plus 24 parity bytes exactly fill the 672 monochrome
# header modules in C4-R1.  This is a shortened systematic RS(84,60) code over
# the same GF(256) convention as the payload's RS(240,200) profile.
TRANSPORT_HEADER_DATA_BYTES = 60
TRANSPORT_HEADER_PARITY_BYTES = 24
TRANSPORT_HEADER_PROFILE = ReedSolomonProfile(
    data_bytes=TRANSPORT_HEADER_DATA_BYTES,
    parity_bytes=TRANSPORT_HEADER_PARITY_BYTES,
    field_exponent=DMOFT_RS_240_200.field_exponent,
    primitive_polynomial=DMOFT_RS_240_200.primitive_polynomial,
    generator=DMOFT_RS_240_200.generator,
    first_consecutive_root=DMOFT_RS_240_200.first_consecutive_root,
)

_PREFIX = struct.Struct(">4sBBBB16sIHIHHHIBBBBBBHI")
_HEADER = struct.Struct(">4sBBBB16sIHIHHHIBBBBBBHII")
assert _PREFIX.size == 56
assert _HEADER.size == TRANSPORT_HEADER_DATA_BYTES
assert (
    TRANSPORT_HEADER_PROFILE.codeword_bytes * 8 == DMOFT_C4_R1_STATIC_LAYOUT.header_block_capacity
)


@dataclass(frozen=True, slots=True)
class TransportFrameHeader:
    frame_type: FrameType
    transfer_mode: TransferMode
    session_id: bytes
    frame_sequence_number: int
    source_block_number: int
    encoding_symbol_identifier: int
    payload_symbol_count: int
    symbol_size: int
    source_block_count: int
    object_length: int
    payload_length: int
    payload_crc32: int
    geometry_profile: GeometryProfileId = GeometryProfileId.C4_R1
    color_profile: ColorProfileCode = ColorProfileCode.C4_R
    inner_fec_profile: InnerFecId = InnerFecId.RS_240_200_INTERLEAVED
    outer_fec_profile: OuterFecId = OuterFecId.DMOFT_XF1
    calibration_revision: int = 0
    flags: int = 0

    @classmethod
    def for_payload(
        cls,
        payload: bytes,
        *,
        frame_type: FrameType,
        transfer_mode: TransferMode,
        session_id: bytes,
        frame_sequence_number: int,
        source_block_number: int,
        encoding_symbol_identifier: int,
        payload_symbol_count: int,
        symbol_size: int,
        source_block_count: int,
        object_length: int,
        color_profile: ColorProfileCode = ColorProfileCode.C4_R,
        outer_fec_profile: OuterFecId = OuterFecId.DMOFT_XF1,
        layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
    ) -> TransportFrameHeader:
        payload = bytes(payload)
        header = cls(
            frame_type=frame_type,
            transfer_mode=transfer_mode,
            session_id=bytes(session_id),
            frame_sequence_number=frame_sequence_number,
            source_block_number=source_block_number,
            encoding_symbol_identifier=encoding_symbol_identifier,
            payload_symbol_count=payload_symbol_count,
            symbol_size=symbol_size,
            source_block_count=source_block_count,
            object_length=object_length,
            payload_length=len(payload),
            payload_crc32=zlib.crc32(payload) & 0xFFFFFFFF,
            color_profile=color_profile,
            outer_fec_profile=outer_fec_profile,
        )
        header.validate(layout=layout)
        return header

    def validate(
        self,
        *,
        layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
    ) -> None:
        _require_layout_header_capacity(layout)
        if not isinstance(self.frame_type, FrameType):
            raise FrameHeaderError("unknown frame type")
        if not isinstance(self.transfer_mode, TransferMode):
            raise FrameHeaderError("unknown transfer mode")
        if not isinstance(self.session_id, bytes) or len(self.session_id) != 16:
            raise FrameHeaderError("session ID must be exactly 16 bytes")
        _require_uint(self.frame_sequence_number, 32, "frame sequence number")
        _require_uint(self.source_block_number, 16, "source block number")
        _require_uint(self.encoding_symbol_identifier, 32, "encoding symbol identifier")
        _require_uint(self.payload_symbol_count, 16, "payload symbol count")
        if not 1 <= self.payload_symbol_count <= 0xFFFF:
            raise FrameHeaderError("payload symbol count is outside 1..65535")
        if self.encoding_symbol_identifier + self.payload_symbol_count - 1 > 0xFFFFFFFF:
            raise FrameHeaderError("payload symbol bundle exceeds the 32-bit ESI space")
        _require_uint(self.symbol_size, 16, "symbol size")
        if not 64 <= self.symbol_size <= 4096 or self.symbol_size % 16:
            raise FrameHeaderError("symbol size must be a multiple of 16 in 64..4096")
        _require_uint(self.source_block_count, 16, "source block count")
        if not 1 <= self.source_block_count <= 0xFFFF:
            raise FrameHeaderError("source block count is outside 1..65535")
        if self.source_block_number >= self.source_block_count:
            raise FrameHeaderError("source block number exceeds the declared block count")
        _require_uint(self.object_length, 32, "object length")
        if not 1 <= self.object_length <= 0xFFFFFFFF:
            raise FrameHeaderError("object length is outside 1..2^32-1")
        _require_uint(self.payload_length, 16, "payload length")
        if self.payload_length != self.payload_symbol_count * self.symbol_size:
            raise FrameHeaderError("payload length does not match symbol count and size")
        if not isinstance(self.color_profile, ColorProfileCode):
            raise FrameHeaderError("unsupported color profile")
        optical_profile = optical_profile_for_code(self.color_profile)
        encoded_capacity = layout.payload_capacity_bytes_for(
            bits_per_symbol=optical_profile.colors.bits_per_cell,
            pilot_offsets=optical_profile.tile_pilot_offsets,
        )
        maximum_payload = DMOFT_RS_240_200.maximum_payload_for_capacity(encoded_capacity)
        if not 1 <= self.payload_length <= maximum_payload:
            raise FrameHeaderError(
                f"payload length exceeds protected frame capacity ({maximum_payload} bytes)"
            )
        _require_uint(self.payload_crc32, 32, "payload CRC32")
        _require_uint(self.calibration_revision, 8, "calibration revision")
        _require_uint(self.flags, 8, "flags")
        if self.flags != 0:
            raise FrameHeaderError("unsupported transport-header flags are set")
        if (
            not isinstance(self.geometry_profile, GeometryProfileId)
            or self.geometry_profile is not GeometryProfileId.C4_R1
        ):
            raise FrameHeaderError("unsupported geometry profile")
        if (
            not isinstance(self.inner_fec_profile, InnerFecId)
            or self.inner_fec_profile is not InnerFecId.RS_240_200_INTERLEAVED
        ):
            raise FrameHeaderError("unsupported inner-FEC profile")
        if not isinstance(self.outer_fec_profile, OuterFecId) or self.outer_fec_profile not in (
            OuterFecId.DMOFT_XF1,
            OuterFecId.RAPTORQ_RFC6330,
        ):
            raise FrameHeaderError("unsupported outer-FEC profile")
        if self.outer_fec_profile is OuterFecId.RAPTORQ_RFC6330:
            if self.source_block_count > 0xFF:
                raise FrameHeaderError("RaptorQ source-block count must fit in 8 bits")
            if self.source_block_number > 0xFF:
                raise FrameHeaderError("RaptorQ source block number must fit in 8 bits")
            if self.encoding_symbol_identifier + self.payload_symbol_count - 1 > 0xFF_FFFF:
                raise FrameHeaderError("RaptorQ ESI bundle must fit in 24 bits")

    def to_bytes(
        self,
        *,
        layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
    ) -> bytes:
        self.validate(layout=layout)
        prefix = _PREFIX.pack(
            PROTOCOL_MAGIC,
            PROTOCOL_MAJOR,
            PROTOCOL_MINOR,
            int(self.frame_type),
            int(self.transfer_mode),
            self.session_id,
            self.frame_sequence_number,
            self.source_block_number,
            self.encoding_symbol_identifier,
            self.payload_symbol_count,
            self.symbol_size,
            self.source_block_count,
            self.object_length,
            int(self.geometry_profile),
            int(self.color_profile),
            int(self.inner_fec_profile),
            int(self.outer_fec_profile),
            self.calibration_revision,
            self.flags,
            self.payload_length,
            self.payload_crc32,
        )
        return prefix + struct.pack(">I", zlib.crc32(prefix) & 0xFFFFFFFF)

    @classmethod
    def from_bytes(
        cls,
        encoded: bytes,
        *,
        layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
    ) -> TransportFrameHeader:
        if len(encoded) != _HEADER.size:
            raise FrameHeaderError(f"transport header must be exactly {_HEADER.size} bytes")
        values = _HEADER.unpack(encoded)
        if values[0] != PROTOCOL_MAGIC:
            raise FrameHeaderError("protocol magic does not match")
        if values[1:3] != (PROTOCOL_MAJOR, PROTOCOL_MINOR):
            raise FrameHeaderError(f"unsupported protocol version {values[1]}.{values[2]}")
        if zlib.crc32(encoded[:-4]) & 0xFFFFFFFF != values[-1]:
            raise FrameHeaderError("transport header CRC32 does not match")
        try:
            header = cls(
                frame_type=FrameType(values[3]),
                transfer_mode=TransferMode(values[4]),
                session_id=values[5],
                frame_sequence_number=values[6],
                source_block_number=values[7],
                encoding_symbol_identifier=values[8],
                payload_symbol_count=values[9],
                symbol_size=values[10],
                source_block_count=values[11],
                object_length=values[12],
                geometry_profile=GeometryProfileId(values[13]),
                color_profile=ColorProfileCode(values[14]),
                inner_fec_profile=InnerFecId(values[15]),
                outer_fec_profile=OuterFecId(values[16]),
                calibration_revision=values[17],
                flags=values[18],
                payload_length=values[19],
                payload_crc32=values[20],
            )
        except ValueError as error:
            raise FrameHeaderError(
                "transport header contains an unknown enum identifier"
            ) from error
        header.validate(layout=layout)
        return header


def encode_transport_header_bits(
    header: TransportFrameHeader,
    *,
    layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
) -> tuple[int, ...]:
    _require_layout_header_capacity(layout)
    encoded = encode_inner_fec(
        header.to_bytes(layout=layout),
        profile=TRANSPORT_HEADER_PROFILE,
    )
    bits = _bytes_to_bits(encoded)
    if len(bits) != layout.header_block_capacity:
        raise AssertionError("protected header does not exactly fill the header region")
    return bits


def decode_transport_header_bits(
    bits: tuple[int, ...],
    *,
    erasure_bit_positions: Collection[int] = (),
    layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
) -> TransportFrameHeader:
    _require_layout_header_capacity(layout)
    required_bits = TRANSPORT_HEADER_PROFILE.codeword_bytes * 8
    if len(bits) != required_bits:
        raise FrameHeaderError(f"protected transport header must be exactly {required_bits} bits")
    if any(type(bit) is not int or bit not in (0, 1) for bit in bits):
        raise FrameHeaderError("protected transport header contains a non-binary value")
    erased_bytes = _header_erasure_bytes(erasure_bit_positions, required_bits=required_bits)
    try:
        decoded = decode_inner_fec(
            _bits_to_bytes(bits),
            payload_length=TRANSPORT_HEADER_DATA_BYTES,
            erasure_positions=erased_bytes,
            profile=TRANSPORT_HEADER_PROFILE,
        )
    except UncorrectableFrameError as error:
        raise FrameHeaderError("transport header Reed-Solomon decoding failed") from error
    return TransportFrameHeader.from_bytes(decoded.payload, layout=layout)


def transport_header_encoded_bit_count() -> int:
    return TRANSPORT_HEADER_PROFILE.codeword_bytes * 8


def _bytes_to_bits(value: bytes) -> tuple[int, ...]:
    return tuple((byte >> shift) & 1 for byte in value for shift in range(7, -1, -1))


def _bits_to_bytes(bits: tuple[int, ...]) -> bytes:
    if len(bits) % 8:
        raise ValueError("bit count must be divisible by eight")
    return bytes(
        sum(bits[offset + bit] << (7 - bit) for bit in range(8))
        for offset in range(0, len(bits), 8)
    )


def _require_uint(value: int, bits: int, field_name: str) -> None:
    if type(value) is not int or not 0 <= value < (1 << bits):
        raise FrameHeaderError(f"{field_name} must fit in an unsigned {bits}-bit integer")


def _require_layout_header_capacity(layout: StaticFrameLayout) -> None:
    required_bits = transport_header_encoded_bit_count()
    block_size = layout.header_bit_size_modules
    if (
        block_size <= 0
        or layout.header_width_modules <= 0
        or layout.header_height_modules <= 0
        or layout.header_width_modules % block_size
        or layout.header_height_modules % block_size
    ):
        raise FrameHeaderError(
            "C4-R1 transport-header dimensions must be positive multiples of its block size"
        )
    if layout.header_block_capacity != required_bits:
        raise FrameHeaderError(
            f"C4-R1 transport-header region must contain exactly {required_bits} monochrome blocks"
        )


def _header_erasure_bytes(
    erasure_bit_positions: Collection[int],
    *,
    required_bits: int,
) -> tuple[int, ...]:
    positions = tuple(erasure_bit_positions)
    if any(type(position) is not int for position in positions):
        raise FrameHeaderError("transport-header erasure positions must be integers")
    if len(set(positions)) != len(positions):
        raise FrameHeaderError("transport-header erasure positions must be unique")
    if any(position < 0 or position >= required_bits for position in positions):
        raise FrameHeaderError("transport-header erasure position is outside the header")
    return tuple(sorted({position // 8 for position in positions}))
