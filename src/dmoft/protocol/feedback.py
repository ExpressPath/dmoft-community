from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum

from dmoft.container.cbor import (
    canonical_cbor_dumps,
    canonical_cbor_loads,
    require_exact_integer_keys,
)
from dmoft.errors import ContainerError
from dmoft.protocol.constants import ColorProfileCode

FEEDBACK_MAGIC = "DMOFT-FEEDBACK"
FEEDBACK_VERSION = 1
_RATE_SCALE = 1_000_000


class CompletionStatus(IntEnum):
    RECEIVING = 0
    OBJECT_RECOVERED = 1
    AUTHENTICATED = 2
    REJECTED = 3


@dataclass(frozen=True, slots=True)
class ReceiverFeedback:
    session_id: bytes
    recovered_source_blocks: tuple[bool, ...]
    accepted_symbol_count: int
    symbol_error_rate: float
    frame_loss_rate: float
    geometric_confidence: float
    recommended_color_profile: ColorProfileCode
    recommended_frame_rate: int
    recommended_cell_size: int
    requested_repair_blocks: tuple[int, ...]
    completion_status: CompletionStatus

    def validate(self) -> None:
        if len(self.session_id) != 16:
            raise ContainerError("feedback session ID must be 16 bytes")
        if not 1 <= len(self.recovered_source_blocks) <= 0xFFFF:
            raise ContainerError("feedback block bitmap length is outside 1..65535")
        if not 0 <= self.accepted_symbol_count <= 0xFFFFFFFF:
            raise ContainerError("accepted symbol count must fit in 32 bits")
        for name, value in (
            ("symbol error rate", self.symbol_error_rate),
            ("frame loss rate", self.frame_loss_rate),
            ("geometric confidence", self.geometric_confidence),
        ):
            if not 0.0 <= value <= 1.0:
                raise ContainerError(f"{name} must be in [0, 1]")
        if not 1 <= self.recommended_frame_rate <= 60:
            raise ContainerError("recommended frame rate is outside 1..60")
        if not 4 <= self.recommended_cell_size <= 64:
            raise ContainerError("recommended cell size is outside 4..64 pixels")
        if len(set(self.requested_repair_blocks)) != len(self.requested_repair_blocks):
            raise ContainerError("requested repair block numbers must be unique")
        if any(
            block < 0 or block >= len(self.recovered_source_blocks)
            for block in self.requested_repair_blocks
        ):
            raise ContainerError("requested repair block is outside the session")

    def to_cbor(self) -> bytes:
        self.validate()
        bitmap = _pack_bitmap(self.recovered_source_blocks)
        return canonical_cbor_dumps(
            {
                0: FEEDBACK_MAGIC,
                1: FEEDBACK_VERSION,
                2: self.session_id,
                3: len(self.recovered_source_blocks),
                4: bitmap,
                5: self.accepted_symbol_count,
                6: round(self.symbol_error_rate * _RATE_SCALE),
                7: round(self.frame_loss_rate * _RATE_SCALE),
                8: round(self.geometric_confidence * _RATE_SCALE),
                9: int(self.recommended_color_profile),
                10: self.recommended_frame_rate,
                11: self.recommended_cell_size,
                12: list(self.requested_repair_blocks),
                13: int(self.completion_status),
            }
        )

    @classmethod
    def from_cbor(cls, encoded: bytes) -> ReceiverFeedback:
        document = canonical_cbor_loads(encoded, maximum_size=4096, expected_type=dict)
        require_exact_integer_keys(document, set(range(14)))
        if document[0] != FEEDBACK_MAGIC or document[1] != FEEDBACK_VERSION:
            raise ContainerError("feedback magic or version is unsupported")
        try:
            block_count = _plain_int(document[3], "feedback block count")
            feedback = cls(
                session_id=_bytes(document[2], "feedback session ID"),
                recovered_source_blocks=_unpack_bitmap(
                    _bytes(document[4], "feedback block bitmap"), block_count
                ),
                accepted_symbol_count=_plain_int(document[5], "accepted symbol count"),
                symbol_error_rate=_rate(document[6], "symbol error rate"),
                frame_loss_rate=_rate(document[7], "frame loss rate"),
                geometric_confidence=_rate(document[8], "geometric confidence"),
                recommended_color_profile=ColorProfileCode(
                    _plain_int(document[9], "recommended color profile")
                ),
                recommended_frame_rate=_plain_int(document[10], "recommended frame rate"),
                recommended_cell_size=_plain_int(document[11], "recommended cell size"),
                requested_repair_blocks=tuple(
                    _plain_int(value, "requested repair block") for value in document[12]
                ),
                completion_status=CompletionStatus(_plain_int(document[13], "completion status")),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise ContainerError("feedback field types or identifiers are invalid") from error
        feedback.validate()
        return feedback


def recommend_channel_settings(
    *,
    current_color_profile: ColorProfileCode,
    current_frame_rate: int,
    current_cell_size: int,
    symbol_error_rate: float,
    frame_loss_rate: float,
    geometric_confidence: float,
) -> tuple[ColorProfileCode, int, int]:
    """Apply the v0.2 advisory adaptation thresholds."""

    if not all(
        0.0 <= value <= 1.0 for value in (symbol_error_rate, frame_loss_rate, geometric_confidence)
    ):
        raise ValueError("channel measurements must be in [0, 1]")
    color = current_color_profile
    # BW-D is a reserved wire identifier, not an implemented renderer/decoder in
    # revision 0.2.  Never emit an advisory setting that this package cannot use.
    if symbol_error_rate > 0.08 and color == ColorProfileCode.C8_F:
        color = ColorProfileCode.C4_R
    frame_rate = max(6, current_frame_rate - 2) if frame_loss_rate > 0.20 else current_frame_rate
    cell_size = min(64, current_cell_size + 2) if geometric_confidence < 0.70 else current_cell_size
    return color, frame_rate, cell_size


def _pack_bitmap(bits: tuple[bool, ...]) -> bytes:
    output = bytearray((len(bits) + 7) // 8)
    for index, bit in enumerate(bits):
        if bit:
            output[index // 8] |= 1 << (7 - (index % 8))
    return bytes(output)


def _unpack_bitmap(encoded: bytes, count: int) -> tuple[bool, ...]:
    if not 1 <= count <= 0xFFFF or len(encoded) != (count + 7) // 8:
        raise ContainerError("feedback block bitmap dimensions are inconsistent")
    if count % 8 and encoded[-1] & ((1 << (8 - (count % 8))) - 1):
        raise ContainerError("feedback block bitmap has non-zero padding bits")
    return tuple(bool(encoded[index // 8] & (1 << (7 - (index % 8)))) for index in range(count))


def _plain_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ContainerError(f"{name} must be an integer")
    return value


def _bytes(value: object, name: str) -> bytes:
    if not isinstance(value, bytes):
        raise ContainerError(f"{name} must be a byte string")
    return value


def _rate(value: object, name: str) -> float:
    encoded = _plain_int(value, name)
    if not 0 <= encoded <= _RATE_SCALE:
        raise ContainerError(f"{name} fixed-point value is outside range")
    return encoded / _RATE_SCALE
