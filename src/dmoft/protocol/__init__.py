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
from dmoft.protocol.profiles import DMOFT_C4_R1

__all__ = [
    "DEFAULT_RESOURCE_LIMITS",
    "DMOFT_C4_R1",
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
    "recommend_channel_settings",
]
