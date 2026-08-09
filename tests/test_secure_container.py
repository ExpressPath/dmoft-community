import cbor2
import pytest

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError as error:
    pytest.skip(f"cryptography backend unavailable: {error}", allow_module_level=True)

from dmoft.container.secure import (
    SenderIdentity,
    build_encrypted_container,
    open_encrypted_container,
)
from dmoft.crypto import ReceiverIdentity, create_receiver_request
from dmoft.errors import ContainerError


def test_secure_container_receiver_bound_round_trip() -> None:
    receiver = ReceiverIdentity.generate()
    request = create_receiver_request(receiver, now=2_000_000_000, lifetime_seconds=600)
    sender = SenderIdentity.generate()
    payload = b'{"private":"AI context"}' * 5000

    built = build_encrypted_container(
        payload,
        logical_file_name="../context.json",
        media_type="application/json",
        receiver_request=request,
        application_profile="ai-context",
        now=2_000_000_010,
        sender_identity=sender,
        high_confidentiality_padding=True,
    )
    sender_public = sender.private_key.public_key().public_bytes_raw()
    public_document = cbor2.loads(built.encoded_container)
    assert public_document[6] is None
    recovered = open_encrypted_container(
        built.encoded_container,
        receiver_request=request,
        receiver_identity=receiver,
        consumed_replay_tokens=set(),
        trusted_senders={sender.key_identifier: Ed25519PublicKey.from_public_bytes(sender_public)},
        require_sender_authentication=True,
        now=2_000_000_020,
    )

    assert recovered.payload == payload
    assert recovered.manifest.logical_file_name == "context.json"
    assert recovered.receiver_authenticated
    assert recovered.sender_authenticated


def test_secure_container_rejects_wrong_receiver_and_modification() -> None:
    receiver = ReceiverIdentity.generate()
    request = create_receiver_request(receiver, now=2_000_000_000, lifetime_seconds=600)
    built = build_encrypted_container(
        b"secret",
        logical_file_name="secret.bin",
        media_type="application/octet-stream",
        receiver_request=request,
        now=2_000_000_010,
    )
    wrong_receiver = ReceiverIdentity.generate()
    with pytest.raises(ContainerError):
        open_encrypted_container(
            built.encoded_container,
            receiver_request=request,
            receiver_identity=wrong_receiver,
            consumed_replay_tokens=set(),
            now=2_000_000_020,
        )

    corrupted = bytearray(built.encoded_container)
    corrupted[-1] ^= 1
    with pytest.raises(ContainerError):
        open_encrypted_container(
            bytes(corrupted),
            receiver_request=request,
            receiver_identity=receiver,
            consumed_replay_tokens=set(),
            now=2_000_000_020,
        )


def test_secure_container_rejects_replay_after_success() -> None:
    receiver = ReceiverIdentity.generate()
    request = create_receiver_request(receiver, now=2_000_000_000, lifetime_seconds=600)
    built = build_encrypted_container(
        b"one-shot payload",
        logical_file_name="payload.bin",
        media_type="application/octet-stream",
        receiver_request=request,
        now=2_000_000_010,
    )
    replay_tokens: set[bytes] = set()

    open_encrypted_container(
        built.encoded_container,
        receiver_request=request,
        receiver_identity=receiver,
        consumed_replay_tokens=replay_tokens,
        now=2_000_000_020,
    )
    with pytest.raises(ContainerError, match="already been consumed"):
        open_encrypted_container(
            built.encoded_container,
            receiver_request=request,
            receiver_identity=receiver,
            consumed_replay_tokens=replay_tokens,
            now=2_000_000_021,
        )


def test_secure_container_rejects_coercive_security_flags_and_version() -> None:
    receiver = ReceiverIdentity.generate()
    request = create_receiver_request(receiver, now=2_000_000_000, lifetime_seconds=600)

    with pytest.raises(TypeError, match="padding"):
        build_encrypted_container(
            b"payload",
            logical_file_name="payload.bin",
            media_type="application/octet-stream",
            receiver_request=request,
            high_confidentiality_padding=1,  # type: ignore[arg-type]
            now=2_000_000_010,
        )

    built = build_encrypted_container(
        b"payload",
        logical_file_name="payload.bin",
        media_type="application/octet-stream",
        receiver_request=request,
        now=2_000_000_010,
    )
    with pytest.raises(TypeError, match="mutable set"):
        open_encrypted_container(
            built.encoded_container,
            receiver_request=request,
            receiver_identity=receiver,
            consumed_replay_tokens=[],  # type: ignore[arg-type]
            now=2_000_000_020,
        )
    with pytest.raises(TypeError, match="boolean"):
        open_encrypted_container(
            built.encoded_container,
            receiver_request=request,
            receiver_identity=receiver,
            consumed_replay_tokens=set(),
            require_sender_authentication=1,  # type: ignore[arg-type]
            now=2_000_000_020,
        )

    document = cbor2.loads(built.encoded_container)
    document[1] = True
    with pytest.raises(ContainerError, match="version"):
        open_encrypted_container(
            cbor2.dumps(document, canonical=True),
            receiver_request=request,
            receiver_identity=receiver,
            consumed_replay_tokens=set(),
            now=2_000_000_020,
        )
