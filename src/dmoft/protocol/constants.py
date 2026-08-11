from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum

PROTOCOL_MAGIC = b"DMOF"
PROTOCOL_MAJOR = 0
PROTOCOL_MINOR = 2


class GeometryProfileId(IntEnum):
    C4_R1 = 1


class ColorProfileCode(IntEnum):
    C4_R = 1
    C8_F = 2
    BW_D = 3


class FrameType(IntEnum):
    BASE = 0
    SYSTEMATIC = 1
    REPAIR = 2


class TransferMode(IntEnum):
    STATIC = 0
    HYBRID = 1
    DYNAMIC = 2


class InnerFecId(IntEnum):
    NONE = 0
    RS_240_200_INTERLEAVED = 1


class OuterFecId(IntEnum):
    NONE = 0
    DMOFT_XF1 = 1
    RAPTORQ_RFC6330 = 2
    # Compatibility spelling used by the earliest laboratory package.  The
    # wire value is unchanged, but this profile is explicitly not RaptorQ.
    SYSTEMATIC_LT_V1 = DMOFT_XF1


class CryptoSuiteId(IntEnum):
    HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305 = 1


class CompressionId(IntEnum):
    NONE = 0
    ZSTD = 1


@dataclass(frozen=True, slots=True)
class ResourceLimits:
    maximum_object_size: int = 64 * 1024 * 1024
    maximum_manifest_size: int = 64 * 1024
    maximum_chunk_count: int = 4096
    maximum_chunk_size: int = 128 * 1024
    maximum_decompression_ratio: int = 100
    maximum_file_name_bytes: int = 255
    maximum_source_blocks: int = 1024
    maximum_symbols_per_block: int = 1024
    maximum_symbol_size: int = 4096
    maximum_processed_symbols_per_block: int = 4096
    maximum_active_sessions: int = 8
    maximum_frame_sequences_per_session: int = 100_000
    maximum_encoded_image_bytes: int = 32 * 1024 * 1024
    maximum_image_dimension: int = 8192
    maximum_image_pixels: int = 32 * 1024 * 1024

    def __post_init__(self) -> None:
        for field_name in self.__dataclass_fields__:
            if getattr(self, field_name) <= 0:
                raise ValueError(f"{field_name} must be positive")


DEFAULT_RESOURCE_LIMITS = ResourceLimits()
