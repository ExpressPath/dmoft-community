from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)

from dmoft.container.secure import SENDER_KEY_ID_DOMAIN, SenderIdentity
from dmoft.crypto.request import ReceiverIdentity
from dmoft.errors import ContainerError

_RECEIVER_KEY_ID_DOMAIN = b"DMOFT-RECEIVER-KEY-ID-v1\x00"


def serialize_receiver_identity(
    identity: ReceiverIdentity,
    *,
    password: bytes | None,
) -> bytes:
    _validate_password(password)
    return identity.private_key.private_bytes(
        Encoding.PEM,
        PrivateFormat.PKCS8,
        BestAvailableEncryption(password) if password is not None else NoEncryption(),
    )


def load_receiver_identity(encoded: bytes, *, password: bytes | None) -> ReceiverIdentity:
    _validate_password(password)
    try:
        private_key = load_pem_private_key(encoded, password=password)
    except (TypeError, ValueError) as error:
        raise ContainerError("receiver identity PEM could not be decrypted or parsed") from error
    if not isinstance(private_key, X25519PrivateKey):
        raise ContainerError("identity PEM does not contain an X25519 private key")
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    key_identifier = hashlib.sha256(_RECEIVER_KEY_ID_DOMAIN + public_key).digest()
    return ReceiverIdentity(private_key=private_key, key_identifier=key_identifier)


def serialize_sender_identity(
    identity: SenderIdentity,
    *,
    password: bytes | None,
) -> bytes:
    identity.validate()
    _validate_password(password)
    return identity.private_key.private_bytes(
        Encoding.PEM,
        PrivateFormat.PKCS8,
        BestAvailableEncryption(password) if password is not None else NoEncryption(),
    )


def load_sender_identity(encoded: bytes, *, password: bytes | None) -> SenderIdentity:
    _validate_password(password)
    try:
        private_key = load_pem_private_key(encoded, password=password)
    except (TypeError, ValueError) as error:
        raise ContainerError("sender identity PEM could not be decrypted or parsed") from error
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ContainerError("identity PEM does not contain an Ed25519 private key")
    identifier = hashlib.sha256(
        SENDER_KEY_ID_DOMAIN + private_key.public_key().public_bytes_raw()
    ).digest()
    return SenderIdentity(private_key, identifier)


def load_sender_public_key(encoded: bytes) -> tuple[bytes, Ed25519PublicKey]:
    try:
        public_key = load_pem_public_key(encoded)
    except ValueError as error:
        raise ContainerError("trusted sender public-key PEM is invalid") from error
    if not isinstance(public_key, Ed25519PublicKey):
        raise ContainerError("trusted sender PEM does not contain an Ed25519 public key")
    identifier = hashlib.sha256(SENDER_KEY_ID_DOMAIN + public_key.public_bytes_raw()).digest()
    return identifier, public_key


def serialize_sender_public_key(identity: SenderIdentity) -> bytes:
    identity.validate()
    return identity.private_key.public_key().public_bytes(
        Encoding.PEM,
        PublicFormat.SubjectPublicKeyInfo,
    )


def _validate_password(password: bytes | None) -> None:
    if password is not None and (type(password) is not bytes or not password):
        raise ValueError("identity password must be non-empty bytes or None")
