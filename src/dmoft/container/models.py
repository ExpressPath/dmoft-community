from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from enum import IntEnum

from dmoft.container.cbor import (
    canonical_cbor_dumps,
    canonical_cbor_loads,
    require_exact_integer_keys,
)
from dmoft.errors import ContainerError
from dmoft.protocol import DEFAULT_RESOURCE_LIMITS, CompressionId, ResourceLimits

MANIFEST_VERSION = 1
MAXIMUM_MANIFEST_LIFETIME_SECONDS = 7 * 24 * 3600
_MEDIA_TYPE_PATTERN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+/[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_APPLICATION_PROFILE_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_WINDOWS_FORBIDDEN_FILE_NAME_CHARACTERS = frozenset('<>:"/\\|?*')
_WINDOWS_RESERVED_FILE_STEMS = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{number}" for number in range(1, 10)}
    | {f"LPT{number}" for number in range(1, 10)}
)


class PermissionPolicy(IntEnum):
    SAVE_ONLY = 0
    USER_CONFIRMATION_REQUIRED = 1


class ExpectedOutputBehavior(IntEnum):
    SAVE_FILE = 0
    DISPLAY_ONLY = 1


@dataclass(frozen=True, slots=True)
class FileManifest:
    logical_file_name: str
    media_type: str
    original_file_size: int
    compressed_payload_size: int
    padded_payload_size: int
    compression_algorithm: CompressionId
    chunk_size: int
    chunk_count: int
    plaintext_digest: bytes
    application_profile: str
    sender_identifier: bytes | None
    creation_time: int
    expiration_time: int
    permission_policy: PermissionPolicy
    expected_output_behavior: ExpectedOutputBehavior

    def to_cbor(self) -> bytes:
        return canonical_cbor_dumps(
            {
                0: MANIFEST_VERSION,
                1: self.logical_file_name,
                2: self.media_type,
                3: self.original_file_size,
                4: self.compressed_payload_size,
                5: self.padded_payload_size,
                6: int(self.compression_algorithm),
                7: self.chunk_size,
                8: self.chunk_count,
                9: self.plaintext_digest,
                10: self.application_profile,
                11: self.sender_identifier,
                12: self.creation_time,
                13: self.expiration_time,
                14: int(self.permission_policy),
                15: int(self.expected_output_behavior),
            }
        )

    @classmethod
    def from_cbor(
        cls,
        encoded: bytes,
        *,
        limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    ) -> FileManifest:
        document = canonical_cbor_loads(
            encoded,
            maximum_size=limits.maximum_manifest_size,
            expected_type=dict,
        )
        require_exact_integer_keys(document, set(range(16)))
        if _require_int(document[0], "version") != MANIFEST_VERSION:
            raise ContainerError("manifest version is unsupported")
        try:
            compression_algorithm = CompressionId(
                _require_int(document[6], "compression algorithm")
            )
            permission_policy = PermissionPolicy(_require_int(document[14], "permission policy"))
            expected_output_behavior = ExpectedOutputBehavior(
                _require_int(document[15], "expected output behavior")
            )
        except ValueError as error:
            raise ContainerError("manifest field types are invalid") from error
        manifest = cls(
            logical_file_name=_require_str(document[1], "logical file name"),
            media_type=_require_str(document[2], "media type"),
            original_file_size=_require_int(document[3], "original file size"),
            compressed_payload_size=_require_int(document[4], "compressed payload size"),
            padded_payload_size=_require_int(document[5], "padded payload size"),
            compression_algorithm=compression_algorithm,
            chunk_size=_require_int(document[7], "chunk size"),
            chunk_count=_require_int(document[8], "chunk count"),
            plaintext_digest=_require_bytes(document[9], "plaintext digest"),
            application_profile=_require_str(document[10], "application profile"),
            sender_identifier=_require_optional_bytes(document[11], "sender identifier"),
            creation_time=_require_int(document[12], "creation time"),
            expiration_time=_require_int(document[13], "expiration time"),
            permission_policy=permission_policy,
            expected_output_behavior=expected_output_behavior,
        )
        manifest.validate(limits=limits)
        return manifest

    def validate(self, *, limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS) -> None:
        if type(self.logical_file_name) is not str:
            raise ContainerError("manifest file name must be text")
        encoded_name = self.logical_file_name.encode("utf-8")
        if not encoded_name or len(encoded_name) > limits.maximum_file_name_bytes:
            raise ContainerError("manifest file name length is invalid")
        if unicodedata.normalize("NFC", self.logical_file_name) != self.logical_file_name:
            raise ContainerError("manifest file name must use NFC normalization")
        if self.logical_file_name != self.logical_file_name.strip():
            raise ContainerError("manifest file name has leading or trailing whitespace")
        if self.logical_file_name.endswith((".", " ")):
            raise ContainerError("manifest file name has an unsafe trailing character")
        if any(
            character in _WINDOWS_FORBIDDEN_FILE_NAME_CHARACTERS
            for character in self.logical_file_name
        ):
            raise ContainerError("manifest file name contains directory or reserved characters")
        if any(
            unicodedata.category(character) in {"Cc", "Cf", "Cs"}
            for character in self.logical_file_name
        ):
            raise ContainerError("manifest file name contains control or formatting characters")
        file_stem = self.logical_file_name.split(".", 1)[0].upper()
        if file_stem in _WINDOWS_RESERVED_FILE_STEMS:
            raise ContainerError("manifest file name is reserved by the operating system")
        if (
            type(self.media_type) is not str
            or _MEDIA_TYPE_PATTERN.fullmatch(self.media_type) is None
        ):
            raise ContainerError("manifest media type is invalid")
        if len(self.media_type.encode("ascii")) > 255:
            raise ContainerError("manifest media type length is invalid")
        size_fields = (
            self.original_file_size,
            self.compressed_payload_size,
            self.padded_payload_size,
            self.chunk_size,
            self.chunk_count,
        )
        if any(type(value) is not int for value in size_fields):
            raise ContainerError("manifest size fields must be integers")
        if not 0 <= self.original_file_size <= limits.maximum_object_size:
            raise ContainerError("manifest original file size exceeds limit")
        if not 0 <= self.compressed_payload_size <= self.padded_payload_size:
            raise ContainerError("manifest compressed and padded sizes are inconsistent")
        if self.padded_payload_size > limits.maximum_object_size:
            raise ContainerError("manifest padded payload size exceeds limit")
        if type(self.compression_algorithm) is not CompressionId:
            raise ContainerError("manifest compression algorithm is unsupported")
        if self.compression_algorithm == CompressionId.NONE:
            if self.compressed_payload_size != self.original_file_size:
                raise ContainerError("uncompressed manifest sizes are inconsistent")
        elif self.compression_algorithm == CompressionId.ZSTD:
            if self.original_file_size == 0 or self.compressed_payload_size == 0:
                raise ContainerError("empty payloads must not use ZSTD")
            if (
                self.original_file_size
                > self.compressed_payload_size * limits.maximum_decompression_ratio
            ):
                raise ContainerError("manifest decompression ratio exceeds limit")
        else:
            raise ContainerError("manifest compression algorithm is unsupported")
        if not 1 <= self.chunk_size <= limits.maximum_chunk_size:
            raise ContainerError("manifest chunk size exceeds limit")
        expected_chunks = max(
            1, (self.padded_payload_size + self.chunk_size - 1) // self.chunk_size
        )
        if self.chunk_count != expected_chunks or self.chunk_count > limits.maximum_chunk_count:
            raise ContainerError("manifest chunk count is inconsistent")
        if type(self.plaintext_digest) is not bytes or len(self.plaintext_digest) != 32:
            raise ContainerError("manifest plaintext digest must be SHA-256")
        if (
            type(self.application_profile) is not str
            or _APPLICATION_PROFILE_PATTERN.fullmatch(self.application_profile) is None
        ):
            raise ContainerError("manifest application profile is invalid")
        if self.sender_identifier is not None and (
            type(self.sender_identifier) is not bytes or len(self.sender_identifier) != 32
        ):
            raise ContainerError("manifest sender identifier must be 32 bytes")
        if type(self.creation_time) is not int or type(self.expiration_time) is not int:
            raise ContainerError("manifest timestamps must be integers")
        if self.creation_time < 0:
            raise ContainerError("manifest creation time cannot be negative")
        if self.expiration_time <= self.creation_time:
            raise ContainerError("manifest expiration must follow creation time")
        if self.expiration_time - self.creation_time > MAXIMUM_MANIFEST_LIFETIME_SECONDS:
            raise ContainerError("manifest lifetime exceeds seven days")
        if type(self.permission_policy) is not PermissionPolicy:
            raise ContainerError("manifest permission policy is invalid")
        if self.permission_policy != PermissionPolicy.USER_CONFIRMATION_REQUIRED:
            raise ContainerError("manifest must require user confirmation")
        if type(self.expected_output_behavior) is not ExpectedOutputBehavior:
            raise ContainerError("manifest output behavior is invalid")


@dataclass(frozen=True, slots=True)
class RecoveredObject:
    payload: bytes
    manifest: FileManifest
    session_id: bytes
    receiver_authenticated: bool
    sender_authenticated: bool

    def __post_init__(self) -> None:
        if type(self.payload) is not bytes:
            raise ValueError("recovered payload must be bytes")
        if type(self.session_id) is not bytes or len(self.session_id) != 16:
            raise ValueError("session_id must be 16 bytes")
        if self.receiver_authenticated is not True:
            raise ValueError("recovered objects must be receiver-authenticated")
        if type(self.sender_authenticated) is not bool:
            raise ValueError("sender_authenticated must be boolean")


def _require_int(value: object, field_name: str) -> int:
    if type(value) is not int:
        raise ContainerError(f"manifest {field_name} must be an integer")
    return value


def _require_bytes(value: object, field_name: str) -> bytes:
    if type(value) is not bytes:
        raise ContainerError(f"manifest {field_name} must be a byte string")
    return value


def _require_optional_bytes(value: object, field_name: str) -> bytes | None:
    if value is None:
        return None
    return _require_bytes(value, field_name)


def _require_str(value: object, field_name: str) -> str:
    if type(value) is not str:
        raise ContainerError(f"manifest {field_name} must be text")
    return value
