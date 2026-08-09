import pytest

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
except ImportError as error:
    pytest.skip(f"cryptography backend unavailable: {error}", allow_module_level=True)

from dmoft.crypto.hpke import hpke_open_base, hpke_seal_base


def test_native_rfc_9180_base_mode_round_trip() -> None:
    receiver = X25519PrivateKey.generate()
    receiver_public = receiver.public_key().public_bytes_raw()
    context_digest = bytes(range(32))
    ciphertext = hpke_seal_base(
        receiver_public,
        b"receiver-bound file key",
        context_digest=context_digest,
    )

    assert ciphertext != b"receiver-bound file key"
    assert hpke_open_base(receiver, ciphertext, context_digest=context_digest) == (
        b"receiver-bound file key"
    )


def test_hpke_context_binding_rejects_substitution() -> None:
    receiver = X25519PrivateKey.generate()
    ciphertext = hpke_seal_base(
        receiver.public_key().public_bytes_raw(),
        b"file key",
        context_digest=bytes(32),
    )

    with pytest.raises(InvalidTag):
        hpke_open_base(receiver, ciphertext, context_digest=bytes([1]) * 32)


def test_hpke_rejects_invalid_lengths_before_backend_processing() -> None:
    receiver = X25519PrivateKey.generate()
    public_key = receiver.public_key().public_bytes_raw()

    with pytest.raises(ValueError, match="plaintext"):
        hpke_seal_base(public_key, bytes(1025), context_digest=bytes(32))
    with pytest.raises(ValueError, match="ciphertext length"):
        hpke_open_base(receiver, bytes(47), context_digest=bytes(32))
    with pytest.raises(ValueError, match="context digest"):
        hpke_seal_base(public_key, b"key", context_digest=bytes(31))
    with pytest.raises(TypeError, match="private key"):
        hpke_open_base(object(), bytes(48), context_digest=bytes(32))  # type: ignore[arg-type]
