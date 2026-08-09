import pytest

from dmoft.errors import ContainerError
from dmoft.protocol import (
    ColorProfileCode,
    CompletionStatus,
    ReceiverFeedback,
    recommend_channel_settings,
)


def test_feedback_canonical_round_trip() -> None:
    feedback = ReceiverFeedback(
        session_id=bytes(range(16)),
        recovered_source_blocks=(True, False, True, False, False, True, False, False, True),
        accepted_symbol_count=123,
        symbol_error_rate=0.081234,
        frame_loss_rate=0.21,
        geometric_confidence=0.69,
        recommended_color_profile=ColorProfileCode.C4_R,
        recommended_frame_rate=8,
        recommended_cell_size=10,
        requested_repair_blocks=(1, 3),
        completion_status=CompletionStatus.RECEIVING,
    )

    assert ReceiverFeedback.from_cbor(feedback.to_cbor()) == feedback


def test_feedback_rejects_nonzero_bitmap_padding() -> None:
    feedback = ReceiverFeedback(
        session_id=bytes(16),
        recovered_source_blocks=(True,),
        accepted_symbol_count=0,
        symbol_error_rate=0,
        frame_loss_rate=0,
        geometric_confidence=1,
        recommended_color_profile=ColorProfileCode.C4_R,
        recommended_frame_rate=10,
        recommended_cell_size=8,
        requested_repair_blocks=(),
        completion_status=CompletionStatus.RECEIVING,
    )
    malformed = bytearray(feedback.to_cbor())
    malformed[-8] ^= 1

    with pytest.raises(ContainerError):
        ReceiverFeedback.from_cbor(bytes(malformed))


def test_adaptation_thresholds() -> None:
    assert recommend_channel_settings(
        current_color_profile=ColorProfileCode.C8_F,
        current_frame_rate=10,
        current_cell_size=8,
        symbol_error_rate=0.09,
        frame_loss_rate=0.21,
        geometric_confidence=0.6,
    ) == (ColorProfileCode.C4_R, 8, 10)
    assert (
        recommend_channel_settings(
            current_color_profile=ColorProfileCode.C4_R,
            current_frame_rate=8,
            current_cell_size=10,
            symbol_error_rate=0.16,
            frame_loss_rate=0,
            geometric_confidence=1,
        )[0]
        == ColorProfileCode.C4_R
    )
