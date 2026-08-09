from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import time
import unicodedata
from collections.abc import MutableSet
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from dmoft.container.cbor import (
    canonical_cbor_dumps,
    canonical_cbor_loads,
    require_exact_integer_keys,
)
from dmoft.container.compression import (
    CompressionResult,
    compress_if_beneficial,
    decompress_bounded,
)
from dmoft.container.models import (
    ExpectedOutputBehavior,
    FileManifest,
    PermissionPolicy,
    RecoveredObject,
)
from dmoft.crypto.hpke import hpke_open_base, hpke_seal_base
from dmoft.crypto.request import ReceiverIdentity, ReceiverRequest
from dmoft.errors import ContainerError
from dmoft.protocol import (
    DEFAULT_RESOURCE_LIMITS,
    CompressionId,
    CryptoSuiteId,
    ResourceLimits,
)

CONTAINER_MAGIC = "DMOFT-CONTAINER"
CONTAINER_VERSION = 1
CONTEXT_MAGIC = "DMOFT-CONTEXT"
CONTEXT_VERSION = 1
KEY_PACKAGE_VERSION = 1
KEY_SCHEDULE_VERSION = 1
MANIFEST_KEY_DOMAIN = b"DMOFT-v0.2/manifest"
CHUNK_KEY_DOMAIN = b"DMOFT-v0.2/chunk\x00"
MAC_KEY_DOMAIN = b"DMOFT-v0.2/container-mac"
MANIFEST_AAD_DOMAIN = b"DMOFT-v0.2/manifest-aad\x00"
CHUNK_AAD_DOMAIN = "DMOFT-v0.2/chunk-aad"
MAC_INPUT_DOMAIN = b"DMOFT-v0.2/container-mac-input\x00"
SIGNATURE_INPUT_DOMAIN = b"DMOFT-Sender-Signature-v0.2\x00"
REPLAY_TOKEN_DOMAIN = b"DMOFT-v0.2/replay-token\x00"
SENDER_KEY_ID_DOMAIN = b"DMOFT-SENDER-KEY-ID-v1\x00"
AEAD_TAG_SIZE = 16
MAXIMUM_CLOCK_SKEW_SECONDS = 300
PADDING_CLASSES = (4 * 1024, 16 * 1024, 64 * 1024, 256 * 1024, 1024 * 1024, 4 * 1024 * 1024)
_UNSAFE_FILE_NAME_CHARACTERS = frozenset('<>:"/\\|?*')
_WINDOWS_RESERVED_FILE_STEMS = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{number}" for number in range(1, 10)}
    | {f"LPT{number}" for number in range(1, 10)}
)


@dataclass(frozen=True, slots=True)
class SenderIdentity:
    private_key: Ed25519PrivateKey
    key_identifier: bytes

    @classmethod
    def generate(cls) -> SenderIdentity:
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key().public_bytes_raw()
        identifier = hashlib.sha256(SENDER_KEY_ID_DOMAIN + public_key).digest()
        return cls(private_key, identifier)

    def validate(self) -> None:
        if type(self.key_identifier) is not bytes or len(self.key_identifier) != 32:
            raise ContainerError("sender key identifier must be 32 bytes")
        expected = hashlib.sha256(
            SENDER_KEY_ID_DOMAIN + self.private_key.public_key().public_bytes_raw()
        ).digest()
        if not secrets.compare_digest(self.key_identifier, expected):
            raise ContainerError("sender key identifier does not match its public key")


@dataclass(frozen=True, slots=True)
class ContainerBuildResult:
    encoded_container: bytes
    session_id: bytes
    manifest: FileManifest
    request_digest: bytes
    context_digest: bytes


def build_encrypted_container(
    payload: bytes,
    *,
    logical_file_name: str,
    media_type: str,
    receiver_request: ReceiverRequest,
    application_profile: str = "file",
    chunk_size: int = 64 * 1024,
    now: int | None = None,
    expiration_seconds: int = 3600,
    high_confidentiality_padding: bool = False,
    sender_identity: SenderIdentity | None = None,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> ContainerBuildResult:
    current_time = int(time.time()) if now is None else now
    if type(current_time) is not int or current_time < 0:
        raise ValueError("current time must be a non-negative integer")
    receiver_request.validate(now=current_time, limits=limits)
    if type(payload) is not bytes:
        raise TypeError("container payload must be bytes")
    if type(high_confidentiality_padding) is not bool:
        raise TypeError("high_confidentiality_padding must be boolean")
    if len(payload) > min(receiver_request.maximum_object_size, limits.maximum_object_size):
        raise ContainerError("input payload exceeds receiver or local object limit")
    if type(chunk_size) is not int or not 1 <= chunk_size <= limits.maximum_chunk_size:
        raise ContainerError("chunk size is outside configured limits")
    if type(expiration_seconds) is not int or not 1 <= expiration_seconds <= 7 * 24 * 3600:
        raise ValueError("container expiration must be in the range 1 second..7 days")
    if sender_identity is not None:
        sender_identity.validate()

    zstd_allowed = int(CompressionId.ZSTD) in receiver_request.supported_compression_algorithms
    compression = compress_if_beneficial(payload, zstd_allowed=zstd_allowed)
    if len(payload) > max(1, len(compression.payload)) * limits.maximum_decompression_ratio:
        compression = CompressionResult(payload, CompressionId.NONE)

    padded_size = _padding_size(len(compression.payload), high_confidentiality_padding)
    if padded_size > min(receiver_request.maximum_object_size, limits.maximum_object_size):
        raise ContainerError("padded payload exceeds receiver or local object limit")
    padded_payload = compression.payload + secrets.token_bytes(
        padded_size - len(compression.payload)
    )
    chunks = _split_chunks(padded_payload, chunk_size)
    if len(chunks) > limits.maximum_chunk_count:
        raise ContainerError("chunk count exceeds configured limit")

    session_id = secrets.token_bytes(16)
    request_bytes = receiver_request.to_cbor()
    request_digest = hashlib.sha256(request_bytes).digest()
    suite_id = int(CryptoSuiteId.HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305)
    public_context: dict[int, object] = {
        0: CONTEXT_MAGIC,
        1: CONTEXT_VERSION,
        2: session_id,
        3: request_digest,
        4: receiver_request.receiver_key_identifier,
        5: suite_id,
        6: chunk_size,
        7: len(chunks),
        8: padded_size,
        9: KEY_SCHEDULE_VERSION,
    }
    context_bytes = canonical_cbor_dumps(public_context)
    context_digest = hashlib.sha256(context_bytes).digest()

    file_master_key = secrets.token_bytes(32)
    key_package = canonical_cbor_dumps(
        {
            0: KEY_PACKAGE_VERSION,
            1: file_master_key,
            2: session_id,
            3: request_digest,
            4: context_digest,
            5: suite_id,
        }
    )
    encapsulated_file_key = hpke_seal_base(
        receiver_request.receiver_public_key,
        key_package,
        context_digest=context_digest,
    )

    sanitized_name = sanitize_display_name(logical_file_name, limits=limits)
    sender_identifier = sender_identity.key_identifier if sender_identity is not None else None
    manifest = FileManifest(
        logical_file_name=sanitized_name,
        media_type=media_type,
        original_file_size=len(payload),
        compressed_payload_size=len(compression.payload),
        padded_payload_size=padded_size,
        compression_algorithm=compression.algorithm,
        chunk_size=chunk_size,
        chunk_count=len(chunks),
        plaintext_digest=hashlib.sha256(payload).digest(),
        application_profile=application_profile,
        sender_identifier=sender_identifier,
        creation_time=current_time,
        expiration_time=current_time + expiration_seconds,
        permission_policy=PermissionPolicy.USER_CONFIRMATION_REQUIRED,
        expected_output_behavior=ExpectedOutputBehavior.SAVE_FILE,
    )
    manifest.validate(limits=limits)

    manifest_key, manifest_nonce = _derive_aead_material(
        file_master_key,
        salt=context_digest,
        info=MANIFEST_KEY_DOMAIN,
    )
    manifest_aad = (
        MANIFEST_AAD_DOMAIN + context_digest + hashlib.sha256(encapsulated_file_key).digest()
    )
    encrypted_manifest = ChaCha20Poly1305(manifest_key).encrypt(
        manifest_nonce,
        manifest.to_cbor(),
        manifest_aad,
    )
    encrypted_manifest_digest = hashlib.sha256(encrypted_manifest).digest()

    encrypted_chunks: list[bytes] = []
    for chunk_index, chunk in enumerate(chunks):
        chunk_key, chunk_nonce = _derive_aead_material(
            file_master_key,
            salt=context_digest,
            info=CHUNK_KEY_DOMAIN + chunk_index.to_bytes(8, "big"),
        )
        chunk_aad = _chunk_aad(
            context_digest=context_digest,
            chunk_index=chunk_index,
            chunk_count=len(chunks),
            plaintext_chunk_length=len(chunk),
            encrypted_manifest_digest=encrypted_manifest_digest,
        )
        encrypted_chunks.append(ChaCha20Poly1305(chunk_key).encrypt(chunk_nonce, chunk, chunk_aad))

    base: dict[int, object] = {
        0: CONTAINER_MAGIC,
        1: CONTAINER_VERSION,
        2: public_context,
        3: encapsulated_file_key,
        4: encrypted_manifest,
        5: encrypted_chunks,
        # Sender identity is sensitive metadata and remains only inside the
        # encrypted manifest. This reserved field is fixed to null in v1.
        6: None,
    }
    mac_key = _derive_key(file_master_key, salt=context_digest, info=MAC_KEY_DOMAIN, length=32)
    container_mac = hmac.new(
        mac_key,
        MAC_INPUT_DOMAIN + canonical_cbor_dumps(base),
        hashlib.sha256,
    ).digest()
    signed_core = {**base, 7: container_mac}
    signature = None
    if sender_identity is not None:
        signature = sender_identity.private_key.sign(
            SIGNATURE_INPUT_DOMAIN + hashlib.sha256(canonical_cbor_dumps(signed_core)).digest()
        )
    encoded_container = canonical_cbor_dumps({**signed_core, 8: signature})
    return ContainerBuildResult(
        encoded_container=encoded_container,
        session_id=session_id,
        manifest=manifest,
        request_digest=request_digest,
        context_digest=context_digest,
    )


def open_encrypted_container(
    encoded_container: bytes,
    *,
    receiver_request: ReceiverRequest,
    receiver_identity: ReceiverIdentity,
    consumed_replay_tokens: MutableSet[bytes],
    trusted_senders: dict[bytes, Ed25519PublicKey] | None = None,
    require_sender_authentication: bool = False,
    now: int | None = None,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> RecoveredObject:
    current_time = int(time.time()) if now is None else now
    if type(current_time) is not int or current_time < 0:
        raise ValueError("current time must be a non-negative integer")
    if not isinstance(consumed_replay_tokens, MutableSet):
        raise TypeError("consumed_replay_tokens must be a mutable set")
    if type(require_sender_authentication) is not bool:
        raise TypeError("require_sender_authentication must be boolean")
    receiver_request.validate(now=current_time, limits=limits)
    if receiver_request.receiver_public_key != receiver_identity.public_key:
        raise ContainerError("receiver identity does not match retained request")
    if receiver_request.receiver_key_identifier != receiver_identity.key_identifier:
        raise ContainerError("receiver key identifier does not match retained request")

    maximum_container_size = (
        min(receiver_request.maximum_object_size, limits.maximum_object_size)
        + limits.maximum_manifest_size
        + (limits.maximum_chunk_count * 32)
        + 4096
    )
    document = canonical_cbor_loads(
        encoded_container,
        maximum_size=maximum_container_size,
        expected_type=dict,
    )
    require_exact_integer_keys(document, set(range(9)))
    if (
        document[0] != CONTAINER_MAGIC
        or _require_int(document[1], "container version") != CONTAINER_VERSION
    ):
        raise ContainerError("container magic or version is unsupported")
    public_context = _require_dict(document[2], "public context")
    require_exact_integer_keys(public_context, set(range(10)))
    _validate_public_context(public_context, receiver_request, limits)
    context_bytes = canonical_cbor_dumps(public_context)
    context_digest = hashlib.sha256(context_bytes).digest()
    session_id = _require_bytes(public_context[2], "session ID", length=16)
    request_digest = hashlib.sha256(receiver_request.to_cbor()).digest()
    replay_token = hashlib.sha256(REPLAY_TOKEN_DOMAIN + request_digest + session_id).digest()
    if replay_token in consumed_replay_tokens:
        raise ContainerError("encrypted container session has already been consumed")

    encapsulated_file_key = _require_bytes(document[3], "encapsulated file key")
    try:
        key_package_bytes = hpke_open_base(
            receiver_identity.private_key,
            encapsulated_file_key,
            context_digest=context_digest,
        )
    except (InvalidTag, ValueError) as error:
        raise ContainerError("HPKE receiver binding failed") from error
    key_package = canonical_cbor_loads(
        key_package_bytes,
        maximum_size=512,
        expected_type=dict,
    )
    require_exact_integer_keys(key_package, set(range(6)))
    file_master_key = _require_bytes(key_package[1], "file master key", length=32)
    key_package_version = _require_int(key_package[0], "key package version")
    key_package_session = _require_bytes(key_package[2], "key package session ID", length=16)
    key_package_request = _require_bytes(key_package[3], "key package request digest", length=32)
    key_package_context = _require_bytes(key_package[4], "key package context digest", length=32)
    key_package_suite = _require_int(key_package[5], "key package crypto suite")
    if (
        key_package_version != KEY_PACKAGE_VERSION
        or not secrets.compare_digest(key_package_session, session_id)
        or not secrets.compare_digest(key_package_request, request_digest)
        or not secrets.compare_digest(key_package_context, context_digest)
        or key_package_suite != public_context[5]
    ):
        raise ContainerError("HPKE key package is not bound to this transfer context")

    if document[6] is not None:
        raise ContainerError("public sender identifier is forbidden")
    base = {key: document[key] for key in range(7)}
    observed_mac = _require_bytes(document[7], "container MAC", length=32)
    mac_key = _derive_key(file_master_key, salt=context_digest, info=MAC_KEY_DOMAIN, length=32)
    expected_mac = hmac.new(
        mac_key,
        MAC_INPUT_DOMAIN + canonical_cbor_dumps(base),
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(observed_mac, expected_mac):
        raise ContainerError("container authentication MAC does not match")

    encrypted_manifest = _require_bytes(document[4], "encrypted manifest")
    if not AEAD_TAG_SIZE <= len(encrypted_manifest) <= limits.maximum_manifest_size + AEAD_TAG_SIZE:
        raise ContainerError("encrypted manifest length is outside configured limits")
    manifest_key, manifest_nonce = _derive_aead_material(
        file_master_key,
        salt=context_digest,
        info=MANIFEST_KEY_DOMAIN,
    )
    manifest_aad = (
        MANIFEST_AAD_DOMAIN + context_digest + hashlib.sha256(encapsulated_file_key).digest()
    )
    try:
        manifest_bytes = ChaCha20Poly1305(manifest_key).decrypt(
            manifest_nonce,
            encrypted_manifest,
            manifest_aad,
        )
    except InvalidTag as error:
        raise ContainerError("encrypted manifest authentication failed") from error
    manifest = FileManifest.from_cbor(manifest_bytes, limits=limits)
    if manifest.creation_time > current_time + MAXIMUM_CLOCK_SKEW_SECONDS:
        raise ContainerError("encrypted manifest creation time is in the future")
    if manifest.expiration_time <= current_time:
        raise ContainerError("encrypted manifest has expired")
    sender_authenticated = _verify_optional_signature(
        signed_core={**base, 7: observed_mac},
        sender_identifier=manifest.sender_identifier,
        signature=document[8],
        trusted_senders=trusted_senders or {},
        required=require_sender_authentication,
    )

    chunk_size = _require_int(public_context[6], "chunk size")
    chunk_count = _require_int(public_context[7], "chunk count")
    padded_size = _require_int(public_context[8], "padded payload size")
    if (
        manifest.chunk_size != chunk_size
        or manifest.chunk_count != chunk_count
        or manifest.padded_payload_size != padded_size
    ):
        raise ContainerError("manifest transport dimensions disagree with public context")
    encrypted_chunks = document[5]
    if type(encrypted_chunks) is not list or len(encrypted_chunks) != chunk_count:
        raise ContainerError("encrypted chunk list length is inconsistent")
    encrypted_manifest_digest = hashlib.sha256(encrypted_manifest).digest()
    padded_payload = bytearray()
    for chunk_index, encoded_chunk in enumerate(encrypted_chunks):
        ciphertext = _require_bytes(encoded_chunk, f"encrypted chunk {chunk_index}")
        remaining = padded_size - len(padded_payload)
        expected_plaintext_length = min(chunk_size, max(0, remaining))
        if len(ciphertext) != expected_plaintext_length + AEAD_TAG_SIZE:
            raise ContainerError(f"encrypted chunk {chunk_index} has an invalid length")
        chunk_key, chunk_nonce = _derive_aead_material(
            file_master_key,
            salt=context_digest,
            info=CHUNK_KEY_DOMAIN + chunk_index.to_bytes(8, "big"),
        )
        chunk_aad = _chunk_aad(
            context_digest=context_digest,
            chunk_index=chunk_index,
            chunk_count=chunk_count,
            plaintext_chunk_length=expected_plaintext_length,
            encrypted_manifest_digest=encrypted_manifest_digest,
        )
        try:
            padded_payload.extend(
                ChaCha20Poly1305(chunk_key).decrypt(
                    chunk_nonce,
                    ciphertext,
                    chunk_aad,
                )
            )
        except InvalidTag as error:
            raise ContainerError(f"encrypted chunk {chunk_index} authentication failed") from error
    if len(padded_payload) != padded_size:
        raise ContainerError("reconstructed padded payload length is inconsistent")

    compressed_payload = bytes(padded_payload[: manifest.compressed_payload_size])
    plaintext = decompress_bounded(
        compressed_payload,
        algorithm=manifest.compression_algorithm,
        expected_size=manifest.original_file_size,
        maximum_size=min(receiver_request.maximum_object_size, limits.maximum_object_size),
        maximum_ratio=limits.maximum_decompression_ratio,
    )
    if not secrets.compare_digest(hashlib.sha256(plaintext).digest(), manifest.plaintext_digest):
        raise ContainerError("whole-file plaintext digest does not match")
    consumed_replay_tokens.add(replay_token)
    return RecoveredObject(
        payload=plaintext,
        manifest=manifest,
        session_id=session_id,
        receiver_authenticated=True,
        sender_authenticated=sender_authenticated,
    )


def sanitize_display_name(name: str, *, limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS) -> str:
    if type(name) is not str:
        raise TypeError("display name must be text")
    candidate = unicodedata.normalize("NFC", name.replace("\\", "/").rsplit("/", 1)[-1])
    candidate = "".join(
        "_"
        if character in _UNSAFE_FILE_NAME_CHARACTERS
        or unicodedata.category(character) in {"Cc", "Cf", "Cs"}
        else character
        for character in candidate
    ).strip(" .")
    if candidate in ("", ".", ".."):
        candidate = "received.bin"
    if candidate.split(".", 1)[0].upper() in _WINDOWS_RESERVED_FILE_STEMS:
        candidate = f"_{candidate}"
    while len(candidate.encode("utf-8")) > limits.maximum_file_name_bytes:
        candidate = candidate[:-1]
    candidate = candidate.rstrip(" .")
    if not candidate:
        return "received.bin"
    return candidate


def _padding_size(payload_size: int, enabled: bool) -> int:
    if not enabled:
        return payload_size
    for size_class in PADDING_CLASSES:
        if payload_size <= size_class:
            return size_class
    quantum = PADDING_CLASSES[-1]
    return math.ceil(payload_size / quantum) * quantum


def _split_chunks(payload: bytes, chunk_size: int) -> list[bytes]:
    if not payload:
        return [b""]
    return [payload[offset : offset + chunk_size] for offset in range(0, len(payload), chunk_size)]


def _derive_aead_material(
    file_master_key: bytes,
    *,
    salt: bytes,
    info: bytes,
) -> tuple[bytes, bytes]:
    material = _derive_key(file_master_key, salt=salt, info=info, length=44)
    return material[:32], material[32:]


def _derive_key(
    file_master_key: bytes,
    *,
    salt: bytes,
    info: bytes,
    length: int,
) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(
        file_master_key
    )


def _chunk_aad(
    *,
    context_digest: bytes,
    chunk_index: int,
    chunk_count: int,
    plaintext_chunk_length: int,
    encrypted_manifest_digest: bytes,
) -> bytes:
    return canonical_cbor_dumps(
        {
            0: CHUNK_AAD_DOMAIN,
            1: context_digest,
            2: chunk_index,
            3: chunk_count,
            4: plaintext_chunk_length,
            5: encrypted_manifest_digest,
        }
    )


def _verify_optional_signature(
    *,
    signed_core: dict[int, object],
    sender_identifier: bytes | None,
    signature: object,
    trusted_senders: dict[bytes, Ed25519PublicKey],
    required: bool,
) -> bool:
    if sender_identifier is None:
        if signature is not None:
            raise ContainerError("sender signature exists without an identifier")
        if required:
            raise ContainerError("sender authentication is required but absent")
        return False
    encoded_signature = _require_bytes(signature, "sender signature", length=64)
    public_key = trusted_senders.get(sender_identifier)
    if public_key is None:
        if required:
            raise ContainerError("sender key is not present in the trust store")
        return False
    trusted_identifier = hashlib.sha256(
        SENDER_KEY_ID_DOMAIN + public_key.public_bytes_raw()
    ).digest()
    if not secrets.compare_digest(sender_identifier, trusted_identifier):
        raise ContainerError("trusted sender identifier does not match its public key")
    signed_digest = hashlib.sha256(canonical_cbor_dumps(signed_core)).digest()
    try:
        public_key.verify(encoded_signature, SIGNATURE_INPUT_DOMAIN + signed_digest)
    except InvalidSignature as error:
        raise ContainerError("sender signature verification failed") from error
    return True


def _validate_public_context(
    context: dict[object, object],
    receiver_request: ReceiverRequest,
    limits: ResourceLimits,
) -> None:
    if (
        context[0] != CONTEXT_MAGIC
        or _require_int(context[1], "public context version") != CONTEXT_VERSION
    ):
        raise ContainerError("public context magic or version is unsupported")
    _require_bytes(context[2], "session ID", length=16)
    request_digest = _require_bytes(context[3], "request digest", length=32)
    if request_digest != hashlib.sha256(receiver_request.to_cbor()).digest():
        raise ContainerError("public context targets a different receiver request")
    receiver_key_identifier = _require_bytes(context[4], "receiver key identifier", length=32)
    if not secrets.compare_digest(
        receiver_key_identifier,
        receiver_request.receiver_key_identifier,
    ):
        raise ContainerError("public context targets a different receiver key")
    crypto_suite = _require_int(context[5], "crypto suite")
    if crypto_suite != int(CryptoSuiteId.HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305):
        raise ContainerError("public context crypto suite is unsupported")
    chunk_size = _require_int(context[6], "chunk size")
    chunk_count = _require_int(context[7], "chunk count")
    padded_size = _require_int(context[8], "padded payload size")
    if not 1 <= chunk_size <= limits.maximum_chunk_size:
        raise ContainerError("public chunk size exceeds limit")
    if not 1 <= chunk_count <= limits.maximum_chunk_count:
        raise ContainerError("public chunk count exceeds limit")
    if (
        not 0
        <= padded_size
        <= min(
            receiver_request.maximum_object_size,
            limits.maximum_object_size,
        )
    ):
        raise ContainerError("public padded payload size exceeds limit")
    expected_chunk_count = max(1, (padded_size + chunk_size - 1) // chunk_size)
    if chunk_count != expected_chunk_count:
        raise ContainerError("public chunk dimensions are inconsistent")
    if _require_int(context[9], "key schedule version") != KEY_SCHEDULE_VERSION:
        raise ContainerError("key schedule version is unsupported")


def _require_dict(value: object, field_name: str) -> dict[object, object]:
    if type(value) is not dict:
        raise ContainerError(f"{field_name} must be a CBOR map")
    return value


def _require_bytes(value: object, field_name: str, *, length: int | None = None) -> bytes:
    if type(value) is not bytes:
        raise ContainerError(f"{field_name} must be a byte string")
    if length is not None and len(value) != length:
        raise ContainerError(f"{field_name} must be {length} bytes")
    return value


def _require_int(value: object, field_name: str) -> int:
    if type(value) is not int:
        raise ContainerError(f"{field_name} must be an integer")
    return value
