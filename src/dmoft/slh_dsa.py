"""FIPS 205 SLH-DSA signature transport profile.

This module only transports and validates the structure of externally produced
SLH-DSA signatures.  It deliberately contains no signing implementation.  A
cryptographic verification claim is available only through an explicitly
supplied verification provider.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterable
from dataclasses import dataclass, replace
from enum import IntEnum
from typing import Protocol, TypeVar

from dmoft.container.cbor import (
    canonical_cbor_dumps,
    canonical_cbor_loads,
    require_exact_integer_keys,
)
from dmoft.errors import ContainerError, FastLaneError, FountainDecodeError, FrameDecodeError
from dmoft.fec import DMOFT_XF1, FountainProfile
from dmoft.optical.image_io import Image
from dmoft.optical.layout import DMOFT_C4_R1_STATIC_LAYOUT, StaticFrameLayout
from dmoft.protocol import DEFAULT_RESOURCE_LIMITS, ResourceLimits, TransferMode
from dmoft.transfer import (
    DynamicTransferGenerator,
    DynamicTransferReceiver,
    TransferPacket,
    TransferProgress,
)

SLH_DSA_FAST_LANE_MAGIC = "DMOFT-SLHDSA-FAST"
SLH_DSA_FAST_LANE_VERSION = 1
MAXIMUM_SLH_DSA_FAST_LANE_SIZE = 64 * 1024
MAXIMUM_SLH_DSA_CONTEXT_SIZE = 255
PUBLIC_KEY_IDENTIFIER_SIZE = 32
MESSAGE_SESSION_ID_SIZE = 16
SLH_DSA_SIGNING_CONTEXT_DOMAIN = b"DMOFT-SLHDSA-FAST-v1\x00"
MAXIMUM_SLH_DSA_APPLICATION_CONTEXT_SIZE = (
    MAXIMUM_SLH_DSA_CONTEXT_SIZE - len(SLH_DSA_SIGNING_CONTEXT_DOMAIN) - MESSAGE_SESSION_ID_SIZE
)

_PUBLIC_KEY_ID_DOMAIN = b"DMOFT-SLHDSA-PKID-v1\x00"
_FIELD_KEYS = set(range(11))
_IntEnumT = TypeVar("_IntEnumT", bound=IntEnum)


class SlhDsaParameterSetId(IntEnum):
    """DMOFT wire IDs for the 12 parameter sets approved by FIPS 205."""

    SHA2_128S = 1
    SHA2_128F = 2
    SHA2_192S = 3
    SHA2_192F = 4
    SHA2_256S = 5
    SHA2_256F = 6
    SHAKE_128S = 7
    SHAKE_128F = 8
    SHAKE_192S = 9
    SHAKE_192F = 10
    SHAKE_256S = 11
    SHAKE_256F = 12


class SlhDsaSignatureMode(IntEnum):
    """FIPS 205 external signature interface."""

    PURE = 0
    PREHASH = 1


class SlhDsaMessageDigestId(IntEnum):
    """Message binding digest, and PH when mode is PREHASH.

    These are the four pre-hash functions explicitly specified by FIPS 205
    Algorithm 23.  SHAKE output lengths are fixed by that algorithm.
    """

    SHA256 = 1
    SHA512 = 2
    SHAKE128_256 = 3
    SHAKE256_512 = 4


@dataclass(frozen=True, slots=True)
class SlhDsaParameterSet:
    parameter_id: SlhDsaParameterSetId
    standard_name: str
    security_category: int
    n: int
    public_key_size: int
    signature_size: int


SLH_DSA_PARAMETER_SETS: dict[SlhDsaParameterSetId, SlhDsaParameterSet] = {
    SlhDsaParameterSetId.SHA2_128S: SlhDsaParameterSet(
        SlhDsaParameterSetId.SHA2_128S, "SLH-DSA-SHA2-128s", 1, 16, 32, 7_856
    ),
    SlhDsaParameterSetId.SHA2_128F: SlhDsaParameterSet(
        SlhDsaParameterSetId.SHA2_128F, "SLH-DSA-SHA2-128f", 1, 16, 32, 17_088
    ),
    SlhDsaParameterSetId.SHA2_192S: SlhDsaParameterSet(
        SlhDsaParameterSetId.SHA2_192S, "SLH-DSA-SHA2-192s", 3, 24, 48, 16_224
    ),
    SlhDsaParameterSetId.SHA2_192F: SlhDsaParameterSet(
        SlhDsaParameterSetId.SHA2_192F, "SLH-DSA-SHA2-192f", 3, 24, 48, 35_664
    ),
    SlhDsaParameterSetId.SHA2_256S: SlhDsaParameterSet(
        SlhDsaParameterSetId.SHA2_256S, "SLH-DSA-SHA2-256s", 5, 32, 64, 29_792
    ),
    SlhDsaParameterSetId.SHA2_256F: SlhDsaParameterSet(
        SlhDsaParameterSetId.SHA2_256F, "SLH-DSA-SHA2-256f", 5, 32, 64, 49_856
    ),
    SlhDsaParameterSetId.SHAKE_128S: SlhDsaParameterSet(
        SlhDsaParameterSetId.SHAKE_128S, "SLH-DSA-SHAKE-128s", 1, 16, 32, 7_856
    ),
    SlhDsaParameterSetId.SHAKE_128F: SlhDsaParameterSet(
        SlhDsaParameterSetId.SHAKE_128F, "SLH-DSA-SHAKE-128f", 1, 16, 32, 17_088
    ),
    SlhDsaParameterSetId.SHAKE_192S: SlhDsaParameterSet(
        SlhDsaParameterSetId.SHAKE_192S, "SLH-DSA-SHAKE-192s", 3, 24, 48, 16_224
    ),
    SlhDsaParameterSetId.SHAKE_192F: SlhDsaParameterSet(
        SlhDsaParameterSetId.SHAKE_192F, "SLH-DSA-SHAKE-192f", 3, 24, 48, 35_664
    ),
    SlhDsaParameterSetId.SHAKE_256S: SlhDsaParameterSet(
        SlhDsaParameterSetId.SHAKE_256S, "SLH-DSA-SHAKE-256s", 5, 32, 64, 29_792
    ),
    SlhDsaParameterSetId.SHAKE_256F: SlhDsaParameterSet(
        SlhDsaParameterSetId.SHAKE_256F, "SLH-DSA-SHAKE-256f", 5, 32, 64, 49_856
    ),
}

SLH_DSA_PARAMETER_SET_BY_NAME: dict[str, SlhDsaParameterSet] = {
    profile.standard_name: profile for profile in SLH_DSA_PARAMETER_SETS.values()
}


def parameter_set_from_name(name: str) -> SlhDsaParameterSet:
    """Resolve one exact, case-sensitive FIPS 205 parameter-set name."""

    try:
        return SLH_DSA_PARAMETER_SET_BY_NAME[name]
    except KeyError as error:
        raise FastLaneError("unknown FIPS 205 SLH-DSA parameter set") from error


def bind_signing_context(session_id: bytes, application_context: bytes) -> bytes:
    """Construct the only FIPS 205 context accepted by fast-lane version 1."""

    _require_exact_bytes("session ID", session_id, MESSAGE_SESSION_ID_SIZE)
    if type(application_context) is not bytes:
        raise TypeError("SLH-DSA application context must be bytes")
    if len(application_context) > MAXIMUM_SLH_DSA_APPLICATION_CONTEXT_SIZE:
        raise ValueError(
            "SLH-DSA application context exceeds the session-bound profile limit "
            f"of {MAXIMUM_SLH_DSA_APPLICATION_CONTEXT_SIZE} bytes"
        )
    return SLH_DSA_SIGNING_CONTEXT_DOMAIN + session_id + application_context


def digest_message(message: bytes, algorithm: SlhDsaMessageDigestId) -> bytes:
    """Compute the untrusted transport-consistency digest.

    For PREHASH objects the bytes equal the specified FIPS 205 PH(M), but this
    helper is not a cryptographic verification boundary. The external provider
    receives the complete message and must recompute PH itself. For PURE objects
    the value only detects transport/application mismatches before verification.
    """

    if type(message) is not bytes:
        raise TypeError("message must be bytes")
    if not isinstance(algorithm, SlhDsaMessageDigestId):
        raise ValueError("message digest algorithm is invalid")
    if algorithm == SlhDsaMessageDigestId.SHA256:
        return hashlib.sha256(message).digest()
    if algorithm == SlhDsaMessageDigestId.SHA512:
        return hashlib.sha512(message).digest()
    if algorithm == SlhDsaMessageDigestId.SHAKE128_256:
        return hashlib.shake_128(message).digest(32)
    if algorithm == SlhDsaMessageDigestId.SHAKE256_512:
        return hashlib.shake_256(message).digest(64)
    raise AssertionError("unhandled SLH-DSA digest algorithm")


def derive_public_key_identifier(
    public_key: bytes,
    parameter_set: SlhDsaParameterSetId,
) -> bytes:
    """Derive a domain-separated identifier from a raw FIPS 205 public key."""

    profile = _parameter_profile(parameter_set)
    _require_exact_bytes("public key", public_key, profile.public_key_size)
    return hashlib.sha256(
        _PUBLIC_KEY_ID_DOMAIN + bytes((int(parameter_set),)) + public_key
    ).digest()


@dataclass(frozen=True, slots=True)
class SlhDsaSignatureObject:
    """Canonical compact response object for one externally created signature.

    This object's signing context is session-bound, but the object is neither
    encrypted nor bound to a receiver identity. Use the secure container profile
    when the signature or its metadata requires confidentiality.
    """

    parameter_set: SlhDsaParameterSetId
    session_id: bytes
    mode: SlhDsaSignatureMode
    context: bytes
    message_digest_algorithm: SlhDsaMessageDigestId
    message_digest: bytes
    public_key_identifier: bytes
    signature: bytes
    public_key: bytes | None = None

    def __post_init__(self) -> None:
        profile = _parameter_profile(self.parameter_set)
        if not isinstance(self.mode, SlhDsaSignatureMode):
            raise ValueError("SLH-DSA signature mode is invalid")
        if not isinstance(self.message_digest_algorithm, SlhDsaMessageDigestId):
            raise ValueError("SLH-DSA message digest algorithm is invalid")
        _require_exact_bytes("session ID", self.session_id, MESSAGE_SESSION_ID_SIZE)
        if type(self.context) is not bytes:
            raise TypeError("SLH-DSA context must be bytes")
        if len(self.context) > MAXIMUM_SLH_DSA_CONTEXT_SIZE:
            raise ValueError("FIPS 205 context exceeds 255 bytes")
        _extract_application_context(self.context, self.session_id)
        _require_exact_bytes(
            "message digest",
            self.message_digest,
            _digest_size(self.message_digest_algorithm),
        )
        _require_exact_bytes(
            "public-key identifier",
            self.public_key_identifier,
            PUBLIC_KEY_IDENTIFIER_SIZE,
        )
        _require_exact_bytes("SLH-DSA signature", self.signature, profile.signature_size)
        _validate_prehash_strength(
            profile,
            mode=self.mode,
            algorithm=self.message_digest_algorithm,
        )
        if self.public_key is not None:
            _require_exact_bytes("SLH-DSA public key", self.public_key, profile.public_key_size)
            expected_identifier = derive_public_key_identifier(
                self.public_key,
                self.parameter_set,
            )
            if not hmac.compare_digest(expected_identifier, self.public_key_identifier):
                raise ValueError("public key does not match its identifier")

    @property
    def profile(self) -> SlhDsaParameterSet:
        return SLH_DSA_PARAMETER_SETS[self.parameter_set]

    @property
    def application_context(self) -> bytes:
        """Return caller data after the mandatory domain and session binding."""

        return _extract_application_context(self.context, self.session_id)

    @classmethod
    def create(
        cls,
        *,
        parameter_set: SlhDsaParameterSetId,
        session_id: bytes,
        mode: SlhDsaSignatureMode,
        application_context: bytes,
        message: bytes,
        message_digest_algorithm: SlhDsaMessageDigestId,
        signature: bytes,
        public_key: bytes | None = None,
        public_key_identifier: bytes | None = None,
    ) -> SlhDsaSignatureObject:
        if public_key is None and public_key_identifier is None:
            raise ValueError("a public key or public-key identifier is required")
        if public_key is not None:
            derived = derive_public_key_identifier(public_key, parameter_set)
            if public_key_identifier is not None and not hmac.compare_digest(
                derived, public_key_identifier
            ):
                raise ValueError("public key does not match the supplied identifier")
            public_key_identifier = derived
        assert public_key_identifier is not None
        return cls(
            parameter_set=parameter_set,
            session_id=session_id,
            mode=mode,
            context=bind_signing_context(session_id, application_context),
            message_digest_algorithm=message_digest_algorithm,
            message_digest=digest_message(message, message_digest_algorithm),
            public_key_identifier=public_key_identifier,
            signature=signature,
            public_key=public_key,
        )

    def to_cbor(self) -> bytes:
        """Encode the exact deterministic fast-lane map."""

        encoded = canonical_cbor_dumps(
            {
                0: SLH_DSA_FAST_LANE_MAGIC,
                1: SLH_DSA_FAST_LANE_VERSION,
                2: int(self.parameter_set),
                3: self.session_id,
                4: int(self.mode),
                5: self.context,
                6: int(self.message_digest_algorithm),
                7: self.message_digest,
                8: self.public_key_identifier,
                9: self.signature,
                10: self.public_key,
            }
        )
        if len(encoded) > MAXIMUM_SLH_DSA_FAST_LANE_SIZE:
            raise FastLaneError("SLH-DSA fast-lane object exceeds its size limit")
        return encoded

    @classmethod
    def from_cbor(
        cls,
        encoded: bytes,
        *,
        maximum_size: int = MAXIMUM_SLH_DSA_FAST_LANE_SIZE,
    ) -> SlhDsaSignatureObject:
        """Strictly parse a deterministic fast-lane object with bounded allocation."""

        if type(maximum_size) is not int or not 1 <= maximum_size <= MAXIMUM_SLH_DSA_FAST_LANE_SIZE:
            raise ValueError("fast-lane CBOR size limit must be in 1..65536")
        try:
            document = canonical_cbor_loads(
                encoded,
                maximum_size=maximum_size,
                expected_type=dict,
            )
            require_exact_integer_keys(document, _FIELD_KEYS)
            if document[0] != SLH_DSA_FAST_LANE_MAGIC:
                raise FastLaneError("SLH-DSA fast-lane magic is invalid")
            if type(document[1]) is not int or document[1] != SLH_DSA_FAST_LANE_VERSION:
                raise FastLaneError("SLH-DSA fast-lane version is unsupported")
            parameter_set = _parse_enum(
                document[2], SlhDsaParameterSetId, "parameter-set identifier"
            )
            mode = _parse_enum(document[4], SlhDsaSignatureMode, "signature mode")
            digest_algorithm = _parse_enum(
                document[6], SlhDsaMessageDigestId, "message digest identifier"
            )
            public_key = document[10]
            if public_key is not None and type(public_key) is not bytes:
                raise FastLaneError("optional SLH-DSA public key must be bytes or null")
            return cls(
                parameter_set=parameter_set,
                session_id=_parse_bytes(document[3], "session ID"),
                mode=mode,
                context=_parse_bytes(document[5], "context"),
                message_digest_algorithm=digest_algorithm,
                message_digest=_parse_bytes(document[7], "message digest"),
                public_key_identifier=_parse_bytes(document[8], "public-key identifier"),
                signature=_parse_bytes(document[9], "signature"),
                public_key=public_key,
            )
        except ContainerError as error:
            raise FastLaneError("invalid deterministic SLH-DSA fast-lane CBOR") from error
        except (TypeError, ValueError) as error:
            raise FastLaneError(str(error)) from error


class SlhDsaVerificationProvider(Protocol):
    """Interface implemented by a vetted external FIPS 205 provider."""

    def verify(
        self,
        *,
        parameter_set: SlhDsaParameterSetId,
        mode: SlhDsaSignatureMode,
        message: bytes,
        context: bytes,
        prehash_algorithm: SlhDsaMessageDigestId | None,
        public_key: bytes,
        signature: bytes,
    ) -> bool: ...


def verify_with_provider(
    signature_object: SlhDsaSignatureObject,
    message: bytes,
    provider: SlhDsaVerificationProvider,
    *,
    expected_session_id: bytes,
    trusted_public_key: bytes,
) -> bool:
    """Verify with an explicit caller-supplied trust anchor and external provider.

    Field 10 is untrusted transport metadata and is never selected as a trust
    anchor. ``expected_session_id`` must come from retained receiver state, and
    ``trusted_public_key`` from an authenticated trust store or another
    policy-approved source. A True result does not itself reject exact-session
    replay; the application must atomically consume the session in persistent
    replay storage before accepting the operation.
    """

    _require_exact_bytes("expected session ID", expected_session_id, MESSAGE_SESSION_ID_SIZE)
    if not hmac.compare_digest(expected_session_id, signature_object.session_id):
        return False
    expected_context = bind_signing_context(
        expected_session_id,
        signature_object.application_context,
    )
    if not hmac.compare_digest(expected_context, signature_object.context):
        return False
    profile = signature_object.profile
    _require_exact_bytes(
        "trusted SLH-DSA public key",
        trusted_public_key,
        profile.public_key_size,
    )
    expected_identifier = derive_public_key_identifier(
        trusted_public_key,
        signature_object.parameter_set,
    )
    if not hmac.compare_digest(
        expected_identifier,
        signature_object.public_key_identifier,
    ):
        return False
    if signature_object.public_key is not None and not hmac.compare_digest(
        signature_object.public_key,
        trusted_public_key,
    ):
        return False
    observed_digest = digest_message(message, signature_object.message_digest_algorithm)
    if not hmac.compare_digest(observed_digest, signature_object.message_digest):
        return False
    prehash = (
        signature_object.message_digest_algorithm
        if signature_object.mode == SlhDsaSignatureMode.PREHASH
        else None
    )
    result = provider.verify(
        parameter_set=signature_object.parameter_set,
        mode=signature_object.mode,
        message=message,
        context=signature_object.context,
        prehash_algorithm=prehash,
        public_key=trusted_public_key,
        signature=signature_object.signature,
    )
    if type(result) is not bool:
        raise TypeError("SLH-DSA verification provider must return bool")
    return result


@dataclass(frozen=True, slots=True)
class SlhDsaFastLaneTransfer:
    signature_object: SlhDsaSignatureObject
    encoded_object: bytes
    frames: DynamicTransferGenerator


def create_fast_lane_transfer(
    *,
    parameter_set: SlhDsaParameterSetId,
    session_id: bytes,
    mode: SlhDsaSignatureMode,
    application_context: bytes,
    message: bytes,
    message_digest_algorithm: SlhDsaMessageDigestId,
    signature: bytes,
    public_key: bytes | None = None,
    public_key_identifier: bytes | None = None,
    transfer_mode: TransferMode | None = None,
    profile: FountainProfile = DMOFT_XF1,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
) -> SlhDsaFastLaneTransfer:
    """Build a systematic-first optical stream around an external signature."""

    signature_object = SlhDsaSignatureObject.create(
        parameter_set=parameter_set,
        session_id=session_id,
        mode=mode,
        application_context=application_context,
        message=message,
        message_digest_algorithm=message_digest_algorithm,
        signature=signature,
        public_key=public_key,
        public_key_identifier=public_key_identifier,
    )
    return stream_fast_lane_object(
        signature_object,
        transfer_mode=transfer_mode,
        profile=profile,
        limits=limits,
        layout=layout,
    )


def stream_fast_lane_object(
    signature_object: SlhDsaSignatureObject,
    *,
    transfer_mode: TransferMode | None = None,
    profile: FountainProfile = DMOFT_XF1,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
) -> SlhDsaFastLaneTransfer:
    """Create a systematic optical stream from a validated signature object."""

    if not isinstance(signature_object, SlhDsaSignatureObject):
        raise TypeError("signature_object must be SlhDsaSignatureObject")
    encoded = signature_object.to_cbor()
    if len(encoded) > limits.maximum_object_size:
        raise FastLaneError("fast-lane object exceeds the optical receiver resource limit")
    frames = DynamicTransferGenerator(
        encoded,
        session_id=signature_object.session_id,
        transfer_mode=transfer_mode,
        profile=profile,
        limits=limits,
        layout=layout,
    )
    return SlhDsaFastLaneTransfer(signature_object, encoded, frames)


class SlhDsaFastLaneReceiver:
    """Decode image arrays or packets; this class never opens a camera device."""

    def __init__(
        self,
        *,
        expected_session_id: bytes | None = None,
        profile: FountainProfile = DMOFT_XF1,
        limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
        layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
        maximum_fast_lane_size: int = MAXIMUM_SLH_DSA_FAST_LANE_SIZE,
    ) -> None:
        if (
            type(maximum_fast_lane_size) is not int
            or not 1 <= maximum_fast_lane_size <= MAXIMUM_SLH_DSA_FAST_LANE_SIZE
        ):
            raise ValueError("fast-lane size limit must be in 1..65536")
        fast_lane_limits = replace(
            limits,
            maximum_object_size=min(
                limits.maximum_object_size,
                maximum_fast_lane_size,
            ),
        )
        self._receiver = DynamicTransferReceiver(
            expected_session_id=expected_session_id,
            profile=profile,
            limits=fast_lane_limits,
            layout=layout,
        )
        self.maximum_fast_lane_size = maximum_fast_lane_size

    @property
    def can_recover_object(self) -> bool:
        return self._receiver.can_recover_object

    @property
    def session_id(self) -> bytes | None:
        return self._receiver.session_id

    @property
    def accepted_symbol_count(self) -> int:
        return self._receiver.accepted_symbol_count

    def process_image(self, image: Image) -> TransferProgress:
        return self._receiver.process_image(image)

    def add_packet(self, packet: TransferPacket) -> TransferProgress:
        return self._receiver.add_packet(packet)

    def reconstruct(self) -> SlhDsaSignatureObject:
        encoded = self._receiver.reconstruct()
        signature_object = SlhDsaSignatureObject.from_cbor(
            encoded,
            maximum_size=self.maximum_fast_lane_size,
        )
        if signature_object.session_id != self._receiver.session_id:
            raise FountainDecodeError("optical and SLH-DSA object session IDs disagree")
        return signature_object


def receive_fast_lane_images(
    images: Iterable[Image],
    *,
    expected_session_id: bytes | None = None,
) -> SlhDsaSignatureObject:
    """Read a finite iterable of already-captured images without device access."""

    receiver = SlhDsaFastLaneReceiver(expected_session_id=expected_session_id)
    for image in images:
        try:
            receiver.process_image(image)
        except FrameDecodeError:
            continue
        if receiver.can_recover_object:
            return receiver.reconstruct()
    raise FountainDecodeError("image sequence ended before the signature was recoverable")


def _parameter_profile(parameter_set: SlhDsaParameterSetId) -> SlhDsaParameterSet:
    if not isinstance(parameter_set, SlhDsaParameterSetId):
        raise ValueError("FIPS 205 parameter-set identifier is invalid")
    return SLH_DSA_PARAMETER_SETS[parameter_set]


def _digest_size(algorithm: SlhDsaMessageDigestId) -> int:
    if algorithm in (
        SlhDsaMessageDigestId.SHA256,
        SlhDsaMessageDigestId.SHAKE128_256,
    ):
        return 32
    return 64


def _extract_application_context(context: bytes, session_id: bytes) -> bytes:
    prefix = SLH_DSA_SIGNING_CONTEXT_DOMAIN + session_id
    if not context.startswith(prefix):
        raise ValueError("FIPS 205 context is not bound to the object's optical session")
    application_context = context[len(prefix) :]
    if len(application_context) > MAXIMUM_SLH_DSA_APPLICATION_CONTEXT_SIZE:
        raise ValueError("FIPS 205 application context exceeds the fast-lane profile limit")
    return application_context


def _validate_prehash_strength(
    profile: SlhDsaParameterSet,
    *,
    mode: SlhDsaSignatureMode,
    algorithm: SlhDsaMessageDigestId,
) -> None:
    if (
        mode == SlhDsaSignatureMode.PREHASH
        and profile.security_category != 1
        and algorithm in (SlhDsaMessageDigestId.SHA256, SlhDsaMessageDigestId.SHAKE128_256)
    ):
        raise ValueError(
            "FIPS 205 permits SHA-256/SHAKE128 pre-hash only for category 1 parameter sets"
        )


def _require_exact_bytes(name: str, value: object, length: int) -> None:
    if type(value) is not bytes:
        raise TypeError(f"{name} must be bytes")
    if len(value) != length:
        raise ValueError(f"{name} must be exactly {length} bytes")


def _parse_bytes(value: object, name: str) -> bytes:
    if type(value) is not bytes:
        raise FastLaneError(f"SLH-DSA {name} must be bytes")
    return value


def _parse_enum(
    value: object,
    enum_type: type[_IntEnumT],
    name: str,
) -> _IntEnumT:
    if type(value) is not int:
        raise FastLaneError(f"SLH-DSA {name} must be an integer")
    try:
        return enum_type(value)
    except ValueError as error:
        raise FastLaneError(f"unknown SLH-DSA {name}") from error


__all__ = [
    "MAXIMUM_SLH_DSA_APPLICATION_CONTEXT_SIZE",
    "MAXIMUM_SLH_DSA_CONTEXT_SIZE",
    "MAXIMUM_SLH_DSA_FAST_LANE_SIZE",
    "MESSAGE_SESSION_ID_SIZE",
    "PUBLIC_KEY_IDENTIFIER_SIZE",
    "SLH_DSA_FAST_LANE_MAGIC",
    "SLH_DSA_FAST_LANE_VERSION",
    "SLH_DSA_PARAMETER_SETS",
    "SLH_DSA_PARAMETER_SET_BY_NAME",
    "SLH_DSA_SIGNING_CONTEXT_DOMAIN",
    "SlhDsaFastLaneReceiver",
    "SlhDsaFastLaneTransfer",
    "SlhDsaMessageDigestId",
    "SlhDsaParameterSet",
    "SlhDsaParameterSetId",
    "SlhDsaSignatureMode",
    "SlhDsaSignatureObject",
    "SlhDsaVerificationProvider",
    "bind_signing_context",
    "create_fast_lane_transfer",
    "derive_public_key_identifier",
    "digest_message",
    "parameter_set_from_name",
    "receive_fast_lane_images",
    "stream_fast_lane_object",
    "verify_with_provider",
]
