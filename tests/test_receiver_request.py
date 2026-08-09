import hashlib
from dataclasses import replace
from pathlib import Path

import cbor2
import cv2
import numpy as np
import pytest

from dmoft.errors import ContainerError
from dmoft.protocol import DEFAULT_RESOURCE_LIMITS

try:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from dmoft.crypto import (
        ReceiverIdentity,
        ReceiverRequest,
        create_receiver_request,
        decode_receiver_request_qr,
        render_receiver_request_qr,
    )
except ImportError as error:
    pytest.skip(f"cryptography backend unavailable: {error}", allow_module_level=True)


def test_receiver_request_canonical_cbor_and_qr_round_trip(tmp_path: Path) -> None:
    from dmoft import cli

    private_key = X25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    identity = ReceiverIdentity(
        private_key,
        hashlib.sha256(b"DMOFT-RECEIVER-KEY-ID-v1\x00" + public_key).digest(),
    )
    request = replace(
        create_receiver_request(identity, now=2_000_000_000, lifetime_seconds=300),
        session_nonce=bytes(range(32)),
    )

    assert ReceiverRequest.from_cbor(request.to_cbor(), now=2_000_000_000) == request
    qr = render_receiver_request_qr(request, pixels_per_module=8)
    camera_image = cv2.GaussianBlur(qr, (3, 3), 0.5)
    decoded = decode_receiver_request_qr(camera_image, now=2_000_000_000)

    assert decoded == request
    decoded.validate(now=2_000_000_100)
    encoded_ok, png = cv2.imencode(".png", qr)
    assert encoded_ok
    request_path = tmp_path / "request.png"
    request_path.write_bytes(png.tobytes())
    assert cli._load_receiver_request(request_path, now=2_000_000_000) == request


def test_receiver_request_expiration_and_size_limits() -> None:
    identity = ReceiverIdentity.generate()
    request = create_receiver_request(identity, now=1000, lifetime_seconds=10)

    with pytest.raises(ContainerError, match="expired"):
        request.validate(now=1011)
    with pytest.raises(ContainerError, match="size"):
        ReceiverRequest.from_cbor(bytes(4097))
    with pytest.raises(ValueError, match="lifetime"):
        create_receiver_request(identity, lifetime_seconds=True)  # type: ignore[arg-type]


def test_receiver_request_rejects_key_id_mismatch_and_duplicate_capabilities() -> None:
    identity = ReceiverIdentity.generate()
    request = create_receiver_request(identity, now=2_000_000_000, lifetime_seconds=300)

    assert request.supported_geometry_profiles == (1,)
    assert request.supported_color_profiles == (1,)

    with pytest.raises(ContainerError, match="does not match"):
        replace(request, receiver_key_identifier=bytes(32)).validate(now=2_000_000_001)
    with pytest.raises(ContainerError, match="duplicate"):
        replace(request, supported_color_profiles=(1, 1)).validate(now=2_000_000_001)
    with pytest.raises(ContainerError, match="uncompressed"):
        replace(request, supported_compression_algorithms=(1,)).validate(now=2_000_000_001)


def test_receiver_request_rejects_coercive_and_ambiguous_cbor() -> None:
    identity = ReceiverIdentity.generate()
    request = create_receiver_request(identity, now=2_000_000_000, lifetime_seconds=300)
    document = cbor2.loads(request.to_cbor())
    document[9] = True

    with pytest.raises(ContainerError, match="integer"):
        ReceiverRequest.from_cbor(
            cbor2.dumps(document, canonical=True),
            now=2_000_000_001,
        )

    canonical = request.to_cbor()
    with pytest.raises(ContainerError, match="deterministic"):
        ReceiverRequest.from_cbor(canonical + b"\x00", now=2_000_000_001)

    document = cbor2.loads(canonical)
    document[1] = True
    with pytest.raises(ContainerError, match="version"):
        ReceiverRequest.from_cbor(
            cbor2.dumps(document, canonical=True),
            now=2_000_000_001,
        )


def test_receiver_request_qr_applies_render_and_decode_image_limits() -> None:
    identity = ReceiverIdentity.generate()
    request = create_receiver_request(identity, now=2_000_000_000)
    limits = replace(
        DEFAULT_RESOURCE_LIMITS,
        maximum_image_dimension=100,
        maximum_image_pixels=10_000,
    )

    with pytest.raises(ValueError, match="dimensions exceed"):
        render_receiver_request_qr(request, limits=limits)

    oversized_view = np.broadcast_to(
        np.zeros((1, 1), dtype=np.uint8),
        (101, 101),
    )
    with pytest.raises(ValueError, match="dimensions exceed"):
        decode_receiver_request_qr(
            oversized_view,
            now=2_000_000_000,
            limits=limits,
        )
