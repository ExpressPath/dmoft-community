from __future__ import annotations

import base64
import binascii
import hashlib
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol, cast

import cv2
import numpy as np
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from numpy.typing import NDArray

from dmoft.container.cbor import (
    canonical_cbor_dumps,
    canonical_cbor_loads,
    require_exact_integer_keys,
)
from dmoft.errors import ContainerError
from dmoft.optical.image_io import validate_image_array, validate_image_dimensions
from dmoft.protocol import (
    DEFAULT_RESOURCE_LIMITS,
    ColorProfileCode,
    CompressionId,
    CryptoSuiteId,
    GeometryProfileId,
    ResourceLimits,
)

REQUEST_MAGIC = "DMOFT-REQUEST"
REQUEST_VERSION = 1
REQUEST_QR_PREFIX = "DMOFTREQ1:"
MAXIMUM_REQUEST_BYTES = 4096
MAXIMUM_CAPABILITIES_PER_FIELD = 64
MAXIMUM_CAPABILITY_IDENTIFIER = 0xFFFF
MAXIMUM_REQUEST_BASE64URL_CHARS = ((MAXIMUM_REQUEST_BYTES + 2) // 3) * 4
_BASE64URL_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
_RECEIVER_KEY_ID_DOMAIN = b"DMOFT-RECEIVER-KEY-ID-v1\x00"


class _QRCodeEncoderParameters(Protocol):
    correction_level: int
    mode: int


class _QRCodeEncoder(Protocol):
    def encode(self, text: str) -> NDArray[np.uint8]: ...


@dataclass(frozen=True, slots=True)
class ReceiverIdentity:
    private_key: X25519PrivateKey
    key_identifier: bytes

    @classmethod
    def generate(cls) -> ReceiverIdentity:
        private_key = X25519PrivateKey.generate()
        public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        key_identifier = hashlib.sha256(_RECEIVER_KEY_ID_DOMAIN + public_key).digest()
        return cls(private_key=private_key, key_identifier=key_identifier)

    @property
    def public_key(self) -> bytes:
        return self.private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


@dataclass(frozen=True, slots=True)
class ReceiverRequest:
    receiver_public_key: bytes
    receiver_key_identifier: bytes
    session_nonce: bytes
    supported_geometry_profiles: tuple[int, ...]
    supported_color_profiles: tuple[int, ...]
    supported_crypto_suites: tuple[int, ...]
    supported_compression_algorithms: tuple[int, ...]
    maximum_object_size: int
    expiration_time: int

    def validate(
        self,
        *,
        now: int | None = None,
        limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    ) -> None:
        current_time = int(time.time()) if now is None else now
        if type(current_time) is not int or current_time < 0:
            raise ValueError("current time must be a non-negative integer")
        if type(self.receiver_public_key) is not bytes or len(self.receiver_public_key) != 32:
            raise ContainerError("receiver public key must be 32 bytes")
        if (
            type(self.receiver_key_identifier) is not bytes
            or len(self.receiver_key_identifier) != 32
        ):
            raise ContainerError("receiver key identifier must be 32 bytes")
        expected_key_identifier = hashlib.sha256(
            _RECEIVER_KEY_ID_DOMAIN + self.receiver_public_key
        ).digest()
        if not secrets.compare_digest(self.receiver_key_identifier, expected_key_identifier):
            raise ContainerError("receiver key identifier does not match its public key")
        if type(self.session_nonce) is not bytes or len(self.session_nonce) != 32:
            raise ContainerError("receiver session nonce must be 32 bytes")
        _validate_capabilities(self.supported_geometry_profiles, "geometry profiles")
        _validate_capabilities(self.supported_color_profiles, "color profiles")
        _validate_capabilities(self.supported_crypto_suites, "crypto suites")
        _validate_capabilities(
            self.supported_compression_algorithms,
            "compression algorithms",
        )
        if (
            int(CryptoSuiteId.HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305)
            not in self.supported_crypto_suites
        ):
            raise ContainerError("receiver does not support the mandatory crypto suite")
        if int(CompressionId.NONE) not in self.supported_compression_algorithms:
            raise ContainerError("receiver must support uncompressed payloads")
        if type(self.maximum_object_size) is not int:
            raise ContainerError("receiver maximum object size must be an integer")
        if not 0 < self.maximum_object_size <= limits.maximum_object_size:
            raise ContainerError("receiver maximum object size is outside local limits")
        if type(self.expiration_time) is not int or self.expiration_time < 0:
            raise ContainerError("receiver request expiration must be a non-negative integer")
        if self.expiration_time <= current_time:
            raise ContainerError("receiver request has expired")
        if self.expiration_time - current_time > 3600:
            raise ContainerError("receiver request lifetime exceeds one hour")

    def to_cbor(self) -> bytes:
        document = {
            0: REQUEST_MAGIC,
            1: REQUEST_VERSION,
            2: self.receiver_public_key,
            3: self.receiver_key_identifier,
            4: self.session_nonce,
            5: list(self.supported_geometry_profiles),
            6: list(self.supported_color_profiles),
            7: list(self.supported_crypto_suites),
            8: list(self.supported_compression_algorithms),
            9: self.maximum_object_size,
            10: self.expiration_time,
        }
        encoded = canonical_cbor_dumps(document)
        if len(encoded) > MAXIMUM_REQUEST_BYTES:
            raise ContainerError("receiver request exceeds encoded size limit")
        return encoded

    @classmethod
    def from_cbor(
        cls,
        encoded: bytes,
        *,
        now: int | None = None,
        limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    ) -> ReceiverRequest:
        document = canonical_cbor_loads(
            encoded,
            maximum_size=MAXIMUM_REQUEST_BYTES,
            expected_type=dict,
        )
        require_exact_integer_keys(document, set(range(11)))
        if (
            document[0] != REQUEST_MAGIC
            or _require_int(document[1], "request version") != REQUEST_VERSION
        ):
            raise ContainerError("receiver request magic or version is unsupported")
        request = cls(
            receiver_public_key=_require_bytes(document[2], "receiver public key"),
            receiver_key_identifier=_require_bytes(document[3], "receiver key identifier"),
            session_nonce=_require_bytes(document[4], "receiver session nonce"),
            supported_geometry_profiles=_parse_capabilities(document[5], "geometry profiles"),
            supported_color_profiles=_parse_capabilities(document[6], "color profiles"),
            supported_crypto_suites=_parse_capabilities(document[7], "crypto suites"),
            supported_compression_algorithms=_parse_capabilities(
                document[8], "compression algorithms"
            ),
            maximum_object_size=_require_int(document[9], "maximum object size"),
            expiration_time=_require_int(document[10], "request expiration"),
        )
        request.validate(now=now, limits=limits)
        return request


def create_receiver_request(
    identity: ReceiverIdentity,
    *,
    now: int | None = None,
    lifetime_seconds: int = 300,
    maximum_object_size: int = DEFAULT_RESOURCE_LIMITS.maximum_object_size,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> ReceiverRequest:
    if type(lifetime_seconds) is not int or not 1 <= lifetime_seconds <= 3600:
        raise ValueError("request lifetime must be in the range 1..3600 seconds")
    current_time = int(time.time()) if now is None else now
    if type(current_time) is not int or current_time < 0:
        raise ValueError("current time must be a non-negative integer")
    request = ReceiverRequest(
        receiver_public_key=identity.public_key,
        receiver_key_identifier=identity.key_identifier,
        session_nonce=secrets.token_bytes(32),
        supported_geometry_profiles=(int(GeometryProfileId.C4_R1),),
        supported_color_profiles=(int(ColorProfileCode.C4_R),),
        supported_crypto_suites=(int(CryptoSuiteId.HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305),),
        supported_compression_algorithms=(int(CompressionId.NONE), int(CompressionId.ZSTD)),
        maximum_object_size=maximum_object_size,
        expiration_time=current_time + lifetime_seconds,
    )
    request.validate(now=current_time, limits=limits)
    return request


def require_c4_r1_support(request: ReceiverRequest) -> None:
    """Fail unless a receiver advertises the only implemented optical profile."""

    if int(GeometryProfileId.C4_R1) not in request.supported_geometry_profiles:
        raise ContainerError("receiver does not support the implemented C4-R1 geometry")
    if int(ColorProfileCode.C4_R) not in request.supported_color_profiles:
        raise ContainerError("receiver does not support the implemented C4-R color profile")


def render_receiver_request_qr(
    request: ReceiverRequest,
    *,
    pixels_per_module: int = 8,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> NDArray[np.uint8]:
    if type(pixels_per_module) is not int or pixels_per_module < 2:
        raise ValueError("QR pixels_per_module must be at least two")
    encoded = base64.urlsafe_b64encode(request.to_cbor()).rstrip(b"=").decode("ascii")
    text = REQUEST_QR_PREFIX + encoded
    parameters_factory = cast(
        Callable[[], _QRCodeEncoderParameters],
        vars(cv2)["QRCodeEncoder_Params"],
    )
    encoder_factory = cast(
        Callable[[_QRCodeEncoderParameters], _QRCodeEncoder],
        vars(cv2)["QRCodeEncoder_create"],
    )
    parameters = parameters_factory()
    parameters.correction_level = cv2.QRCodeEncoder_CORRECT_LEVEL_Q
    parameters.mode = cv2.QRCodeEncoder_MODE_BYTE
    try:
        modules = encoder_factory(parameters).encode(text)
    except cv2.error as error:
        raise ContainerError("OpenCV could not encode the receiver request QR") from error
    bordered = cv2.copyMakeBorder(modules, 4, 4, 4, 4, cv2.BORDER_CONSTANT, value=255)
    target_width = int(bordered.shape[1]) * pixels_per_module
    target_height = int(bordered.shape[0]) * pixels_per_module
    validate_image_dimensions(
        target_width,
        target_height,
        limits=limits,
        name="rendered receiver-request QR",
    )
    return np.asarray(
        cv2.resize(
            bordered,
            (target_width, target_height),
            interpolation=cv2.INTER_NEAREST,
        ),
        dtype=np.uint8,
    )


def decode_receiver_request_qr(
    image: NDArray[np.uint8],
    *,
    now: int | None = None,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> ReceiverRequest:
    normalized = validate_image_array(image, limits=limits, name="receiver-request QR image")
    try:
        text, _, _ = cv2.QRCodeDetector().detectAndDecode(normalized)
    except cv2.error as error:
        raise ContainerError("OpenCV could not decode the receiver request QR") from error
    if not text.startswith(REQUEST_QR_PREFIX):
        raise ContainerError("image does not contain a DMOFT receiver request")
    encoded = text[len(REQUEST_QR_PREFIX) :]
    if (
        not encoded
        or len(encoded) > MAXIMUM_REQUEST_BASE64URL_CHARS
        or any(character not in _BASE64URL_ALPHABET for character in encoded)
    ):
        raise ContainerError("receiver request QR uses invalid base64url")
    try:
        padding = "=" * (-len(encoded) % 4)
        request_bytes = base64.b64decode(encoded + padding, altchars=b"-_", validate=True)
    except (ValueError, binascii.Error) as error:
        raise ContainerError("receiver request QR uses invalid base64url") from error
    canonical_text = base64.urlsafe_b64encode(request_bytes).rstrip(b"=").decode("ascii")
    if not secrets.compare_digest(encoded, canonical_text):
        raise ContainerError("receiver request QR uses non-canonical base64url")
    return ReceiverRequest.from_cbor(request_bytes, now=now, limits=limits)


def _parse_capabilities(value: object, field_name: str) -> tuple[int, ...]:
    if type(value) is not list:
        raise ContainerError(f"receiver {field_name} must be an array")
    capabilities = tuple(_require_int(item, field_name) for item in value)
    _validate_capabilities(capabilities, field_name)
    return capabilities


def _validate_capabilities(capabilities: object, field_name: str) -> None:
    if type(capabilities) is not tuple or not capabilities:
        raise ContainerError(f"receiver must advertise {field_name}")
    if len(capabilities) > MAXIMUM_CAPABILITIES_PER_FIELD:
        raise ContainerError(f"receiver advertises too many {field_name}")
    if any(
        type(identifier) is not int or not 0 <= identifier <= MAXIMUM_CAPABILITY_IDENTIFIER
        for identifier in capabilities
    ):
        raise ContainerError(f"receiver {field_name} contain an invalid identifier")
    if len(set(capabilities)) != len(capabilities):
        raise ContainerError(f"receiver {field_name} contain duplicate identifiers")


def _require_bytes(value: object, field_name: str) -> bytes:
    if type(value) is not bytes:
        raise ContainerError(f"{field_name} must be a byte string")
    return value


def _require_int(value: object, field_name: str) -> int:
    if type(value) is not int:
        raise ContainerError(f"{field_name} must be an integer")
    return value
