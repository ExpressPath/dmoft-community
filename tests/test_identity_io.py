import pytest

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError as error:
    pytest.skip(f"cryptography backend unavailable: {error}", allow_module_level=True)

from dmoft.container.secure import SenderIdentity
from dmoft.crypto import (
    ReceiverIdentity,
    load_receiver_identity,
    load_sender_identity,
    load_sender_public_key,
    serialize_receiver_identity,
    serialize_sender_identity,
    serialize_sender_public_key,
)


def test_receiver_identity_encrypted_pem_round_trip() -> None:
    identity = ReceiverIdentity.generate()
    restored = load_receiver_identity(
        serialize_receiver_identity(identity, password=b"correct horse battery staple"),
        password=b"correct horse battery staple",
    )

    assert restored.public_key == identity.public_key
    assert restored.key_identifier == identity.key_identifier


def test_sender_identity_and_public_key_round_trip() -> None:
    identity = SenderIdentity.generate()
    restored = load_sender_identity(
        serialize_sender_identity(identity, password=None),
        password=None,
    )
    identifier, public_key = load_sender_public_key(serialize_sender_public_key(identity))

    assert restored.key_identifier == identity.key_identifier == identifier
    assert isinstance(public_key, Ed25519PublicKey)
