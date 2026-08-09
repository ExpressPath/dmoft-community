"""Protocol data models and profiles."""

from dmoft.protocol.constants import (
    DEFAULT_RESOURCE_LIMITS,
    PROTOCOL_MAGIC,
    PROTOCOL_MAJOR,
    PROTOCOL_MINOR,
    ColorProfileCode,
    CompressionId,
    CryptoSuiteId,
    FrameType,
    GeometryProfileId,
    InnerFecId,
    OuterFecId,
    ResourceLimits,
    TransferMode,
)
from dmoft.protocol.feedback import (
    CompletionStatus,
    ReceiverFeedback,
    recommend_channel_settings,
)
from dmoft.protocol.models import (
    ColorProfile,
    ColorProfileId,
    GeometryProfile,
    InnerFecProfile,
    OpticalProfile,
)
from dmoft.protocol.profiles import (
    DMOFT_BW_D,
    DMOFT_C4_R1,
    DMOFT_C8_F,
    color_code_for_profile,
    optical_profile_for_code,
)

__all__ = [
    "DEFAULT_RESOURCE_LIMITS",
    "DMOFT_BW_D",
    "DMOFT_C4_R1",
    "DMOFT_C8_F",
    "PROTOCOL_MAGIC",
    "PROTOCOL_MAJOR",
    "PROTOCOL_MINOR",
    "ColorProfile",
    "ColorProfileCode",
    "ColorProfileId",
    "CompletionStatus",
    "CompressionId",
    "CryptoSuiteId",
    "FrameType",
    "GeometryProfile",
    "GeometryProfileId",
    "InnerFecId",
    "InnerFecProfile",
    "OpticalProfile",
    "OuterFecId",
    "ReceiverFeedback",
    "ResourceLimits",
    "TransferMode",
    "color_code_for_profile",
    "optical_profile_for_code",
    "recommend_channel_settings",
]
