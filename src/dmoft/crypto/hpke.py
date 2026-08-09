from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, Suite

HPKE_INFO_DOMAIN = b"DMOFT-HPKE-v0.2\x00"
X25519_PUBLIC_KEY_SIZE = 32
HPKE_AEAD_TAG_SIZE = 16
MAXIMUM_HPKE_PLAINTEXT_SIZE = 1024
MINIMUM_HPKE_CIPHERTEXT_SIZE = X25519_PUBLIC_KEY_SIZE + HPKE_AEAD_TAG_SIZE
MAXIMUM_HPKE_CIPHERTEXT_SIZE = MINIMUM_HPKE_CIPHERTEXT_SIZE + MAXIMUM_HPKE_PLAINTEXT_SIZE

_SUITE = Suite(KEM.X25519, KDF.HKDF_SHA256, AEAD.CHACHA20_POLY1305)


def hpke_seal_base(
    recipient_public_key: bytes,
    plaintext: bytes,
    *,
    context_digest: bytes,
) -> bytes:
    """Encrypt with RFC 9180 Base mode using the mandatory DMOFT suite.

    The returned value is the RFC-defined ``enc || ct`` single-shot encoding.
    """

    if type(recipient_public_key) is not bytes or len(recipient_public_key) != 32:
        raise ValueError("X25519 public key must be 32 bytes")
    if type(plaintext) is not bytes:
        raise TypeError("HPKE plaintext must be bytes")
    if len(plaintext) > MAXIMUM_HPKE_PLAINTEXT_SIZE:
        raise ValueError("HPKE plaintext exceeds the key-package size limit")
    if type(context_digest) is not bytes or len(context_digest) != 32:
        raise ValueError("HPKE context digest must be 32 bytes")
    public_key = X25519PublicKey.from_public_bytes(recipient_public_key)
    return _SUITE.encrypt(
        plaintext,
        public_key,
        info=HPKE_INFO_DOMAIN + context_digest,
    )


def hpke_open_base(
    recipient_private_key: X25519PrivateKey,
    ciphertext: bytes,
    *,
    context_digest: bytes,
) -> bytes:
    if not isinstance(recipient_private_key, X25519PrivateKey):
        raise TypeError("recipient private key must be X25519")
    if type(ciphertext) is not bytes:
        raise TypeError("HPKE ciphertext must be bytes")
    if not MINIMUM_HPKE_CIPHERTEXT_SIZE <= len(ciphertext) <= MAXIMUM_HPKE_CIPHERTEXT_SIZE:
        raise ValueError("HPKE ciphertext length is outside the key-package limits")
    if type(context_digest) is not bytes or len(context_digest) != 32:
        raise ValueError("HPKE context digest must be 32 bytes")
    return _SUITE.decrypt(
        ciphertext,
        recipient_private_key,
        info=HPKE_INFO_DOMAIN + context_digest,
    )
