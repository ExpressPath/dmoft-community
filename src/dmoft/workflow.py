from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dmoft.container.models import RecoveredObject
from dmoft.container.secure import (
    ContainerBuildResult,
    SenderIdentity,
    build_encrypted_container,
    open_encrypted_container,
)
from dmoft.crypto.request import ReceiverIdentity, ReceiverRequest, require_c4_r1_support
from dmoft.errors import ContainerError, FountainDecodeError, FrameDecodeError
from dmoft.optical.image_io import Image
from dmoft.protocol import DEFAULT_RESOURCE_LIMITS, ResourceLimits
from dmoft.receiver import PersistentReplayTokenSet, ReplayCache, store_recovered_object
from dmoft.transfer import DynamicTransferGenerator, DynamicTransferSessionManager


@dataclass(frozen=True, slots=True)
class SecureTransfer:
    container: ContainerBuildResult
    frames: DynamicTransferGenerator


@dataclass(frozen=True, slots=True)
class SecureReceiveResult:
    recovered: RecoveredObject
    output_path: Path
    accepted_frames: int
    rejected_frames: int


def create_secure_transfer(
    payload: bytes,
    *,
    logical_file_name: str,
    media_type: str,
    receiver_request: ReceiverRequest,
    application_profile: str = "file",
    chunk_size: int = 64 * 1024,
    high_confidentiality_padding: bool = False,
    sender_identity: SenderIdentity | None = None,
    now: int | None = None,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> SecureTransfer:
    require_c4_r1_support(receiver_request)
    container = build_encrypted_container(
        payload,
        logical_file_name=logical_file_name,
        media_type=media_type,
        receiver_request=receiver_request,
        application_profile=application_profile,
        chunk_size=chunk_size,
        high_confidentiality_padding=high_confidentiality_padding,
        sender_identity=sender_identity,
        now=now,
        limits=limits,
    )
    frames = DynamicTransferGenerator(
        container.encoded_container,
        session_id=container.session_id,
        limits=limits,
    )
    return SecureTransfer(container=container, frames=frames)


def authenticate_and_store_container(
    encoded_container: bytes,
    *,
    receiver_request: ReceiverRequest,
    receiver_identity: ReceiverIdentity,
    replay_cache: ReplayCache,
    destination_directory: Path,
    user_approved: bool,
    trusted_senders: dict[bytes, Ed25519PublicKey] | None = None,
    require_sender_authentication: bool = False,
    overwrite: bool = False,
    forbidden_output_paths: Iterable[Path] = (),
    now: int | None = None,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> tuple[RecoveredObject, Path]:
    if not user_approved:
        raise ContainerError("explicit user approval is required before authenticated output")
    # The persistent adapter atomically consumes the session ID, request nonce,
    # and secure-container replay token only after all authentication succeeds.
    public_session_id = _public_session_id(encoded_container, limits=limits)
    replay_tokens = PersistentReplayTokenSet(
        replay_cache,
        session_id=public_session_id,
        request_nonce=receiver_request.session_nonce,
        expires_at=receiver_request.expiration_time,
        now=now,
    )
    recovered = open_encrypted_container(
        encoded_container,
        receiver_request=receiver_request,
        receiver_identity=receiver_identity,
        consumed_replay_tokens=replay_tokens,
        trusted_senders=trusted_senders,
        require_sender_authentication=require_sender_authentication,
        now=now,
        limits=limits,
    )
    if recovered.session_id != public_session_id:
        raise FountainDecodeError("authenticated and public container session IDs disagree")
    output_path = store_recovered_object(
        recovered,
        destination_directory,
        user_approved=user_approved,
        overwrite=overwrite,
        require_sender_authentication=require_sender_authentication,
        forbidden_paths=(*replay_cache.protected_paths, *forbidden_output_paths),
    )
    return recovered, output_path


def receive_camera_frames(
    images: Iterable[Image],
    *,
    receiver_request: ReceiverRequest,
    receiver_identity: ReceiverIdentity,
    replay_cache: ReplayCache,
    destination_directory: Path,
    user_approved: bool,
    trusted_senders: dict[bytes, Ed25519PublicKey] | None = None,
    require_sender_authentication: bool = False,
    overwrite: bool = False,
    forbidden_output_paths: Iterable[Path] = (),
    now: int | None = None,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> SecureReceiveResult:
    stream = DynamicTransferSessionManager(limits=limits)
    accepted = rejected = 0
    for image in images:
        try:
            stream.process_image(image)
        except (FrameDecodeError, FountainDecodeError, ValueError):
            rejected += 1
            continue
        accepted += 1
        if stream.can_recover_object:
            break
    if not stream.can_recover_object:
        raise FountainDecodeError("camera stream ended before the encrypted object was recoverable")
    encoded_container = stream.reconstruct()
    public_session_id = _public_session_id(encoded_container, limits=limits)
    if stream.session_id != public_session_id:
        raise FountainDecodeError("optical and public container session IDs disagree")
    recovered, output_path = authenticate_and_store_container(
        encoded_container,
        receiver_request=receiver_request,
        receiver_identity=receiver_identity,
        replay_cache=replay_cache,
        destination_directory=destination_directory,
        user_approved=user_approved,
        trusted_senders=trusted_senders,
        require_sender_authentication=require_sender_authentication,
        overwrite=overwrite,
        forbidden_output_paths=forbidden_output_paths,
        now=now,
        limits=limits,
    )
    return SecureReceiveResult(recovered, output_path, accepted, rejected)


def _public_session_id(
    encoded_container: bytes,
    *,
    limits: ResourceLimits,
) -> bytes:
    from dmoft.container.inspect import inspect_public_container

    return inspect_public_container(encoded_container, limits=limits).session_id
