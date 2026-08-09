from __future__ import annotations

import hashlib
import inspect
from dataclasses import replace

import cbor2
import pytest

import dmoft.slh_dsa as slh_dsa_module
from dmoft.container.cbor import canonical_cbor_dumps
from dmoft.errors import FastLaneError
from dmoft.slh_dsa import (
    MAXIMUM_SLH_DSA_APPLICATION_CONTEXT_SIZE,
    MAXIMUM_SLH_DSA_FAST_LANE_SIZE,
    SLH_DSA_PARAMETER_SETS,
    SLH_DSA_SIGNING_CONTEXT_DOMAIN,
    SlhDsaMessageDigestId,
    SlhDsaParameterSetId,
    SlhDsaSignatureMode,
    SlhDsaSignatureObject,
    bind_signing_context,
    derive_public_key_identifier,
    digest_message,
    parameter_set_from_name,
    verify_with_provider,
)

SESSION_ID = bytes(range(16))
MESSAGE = b"FIPS 205 optical"

EXPECTED_PARAMETER_SETS = {
    "SLH-DSA-SHA2-128s": (1, 16, 32, 7_856),
    "SLH-DSA-SHA2-128f": (1, 16, 32, 17_088),
    "SLH-DSA-SHA2-192s": (3, 24, 48, 16_224),
    "SLH-DSA-SHA2-192f": (3, 24, 48, 35_664),
    "SLH-DSA-SHA2-256s": (5, 32, 64, 29_792),
    "SLH-DSA-SHA2-256f": (5, 32, 64, 49_856),
    "SLH-DSA-SHAKE-128s": (1, 16, 32, 7_856),
    "SLH-DSA-SHAKE-128f": (1, 16, 32, 17_088),
    "SLH-DSA-SHAKE-192s": (3, 24, 48, 16_224),
    "SLH-DSA-SHAKE-192f": (3, 24, 48, 35_664),
    "SLH-DSA-SHAKE-256s": (5, 32, 64, 29_792),
    "SLH-DSA-SHAKE-256f": (5, 32, 64, 49_856),
}


def _object(
    parameter_set: SlhDsaParameterSetId = SlhDsaParameterSetId.SHA2_128S,
    *,
    mode: SlhDsaSignatureMode = SlhDsaSignatureMode.PURE,
    digest_algorithm: SlhDsaMessageDigestId = SlhDsaMessageDigestId.SHA256,
    include_public_key: bool = True,
) -> SlhDsaSignatureObject:
    profile = SLH_DSA_PARAMETER_SETS[parameter_set]
    public_key = bytes(index % 251 for index in range(profile.public_key_size))
    return SlhDsaSignatureObject.create(
        parameter_set=parameter_set,
        session_id=SESSION_ID,
        mode=mode,
        application_context=b"dmoft",
        message=MESSAGE,
        message_digest_algorithm=digest_algorithm,
        signature=bytes(index % 251 for index in range(profile.signature_size)),
        public_key=public_key if include_public_key else None,
        public_key_identifier=(
            None if include_public_key else derive_public_key_identifier(public_key, parameter_set)
        ),
    )


def test_fips_205_parameter_table_has_all_exact_standard_sizes() -> None:
    observed = {
        profile.standard_name: (
            profile.security_category,
            profile.n,
            profile.public_key_size,
            profile.signature_size,
        )
        for profile in SLH_DSA_PARAMETER_SETS.values()
    }
    assert observed == EXPECTED_PARAMETER_SETS
    assert len(SlhDsaParameterSetId) == 12


@pytest.mark.parametrize("parameter_set", list(SlhDsaParameterSetId))
def test_every_fips_205_parameter_set_round_trips(parameter_set: SlhDsaParameterSetId) -> None:
    original = _object(parameter_set)
    encoded = original.to_cbor()

    assert len(encoded) <= MAXIMUM_SLH_DSA_FAST_LANE_SIZE
    assert SlhDsaSignatureObject.from_cbor(encoded) == original
    assert parameter_set_from_name(original.profile.standard_name) == original.profile


def test_frozen_fast_lane_golden_vector() -> None:
    encoded = _object().to_cbor()

    assert len(encoded) == 8_056
    assert (
        hashlib.sha256(encoded).hexdigest()
        == "35b651393da34da06c4a4d7504650ed40d3dea1dbbd1aaac9cd6ac8cf6f1b985"
    )
    assert encoded[:32].hex() == "ab0071444d4f46542d534c484453412d46415354010102010350000102030405"


@pytest.mark.parametrize(
    ("algorithm", "expected_size"),
    [
        (SlhDsaMessageDigestId.SHA256, 32),
        (SlhDsaMessageDigestId.SHA512, 64),
        (SlhDsaMessageDigestId.SHAKE128_256, 32),
        (SlhDsaMessageDigestId.SHAKE256_512, 64),
    ],
)
def test_message_binding_digest_sizes(
    algorithm: SlhDsaMessageDigestId,
    expected_size: int,
) -> None:
    assert len(digest_message(MESSAGE, algorithm)) == expected_size


def test_signing_context_is_domain_and_session_bound() -> None:
    bound = bind_signing_context(SESSION_ID, b"wallet")

    assert bound == SLH_DSA_SIGNING_CONTEXT_DOMAIN + SESSION_ID + b"wallet"
    assert _object().application_context == b"dmoft"
    assert len(bound) <= 255
    with pytest.raises(ValueError, match="profile limit"):
        bind_signing_context(
            SESSION_ID,
            bytes(MAXIMUM_SLH_DSA_APPLICATION_CONTEXT_SIZE + 1),
        )
    with pytest.raises(ValueError, match="not bound"):
        replace(_object(), context=b"unbound")
    with pytest.raises(ValueError, match="not bound"):
        replace(_object(), session_id=bytes(reversed(SESSION_ID)))


def test_prehash_strength_rules_follow_fips_205() -> None:
    assert _object(
        SlhDsaParameterSetId.SHA2_128S,
        mode=SlhDsaSignatureMode.PREHASH,
        digest_algorithm=SlhDsaMessageDigestId.SHA256,
    )
    assert _object(
        SlhDsaParameterSetId.SHA2_256S,
        mode=SlhDsaSignatureMode.PREHASH,
        digest_algorithm=SlhDsaMessageDigestId.SHA512,
    )
    with pytest.raises(ValueError, match="category 1"):
        _object(
            SlhDsaParameterSetId.SHA2_192S,
            mode=SlhDsaSignatureMode.PREHASH,
            digest_algorithm=SlhDsaMessageDigestId.SHAKE128_256,
        )


def test_object_rejects_wrong_signature_key_context_and_binding_sizes() -> None:
    original = _object()
    with pytest.raises(ValueError, match="7856"):
        replace(original, signature=original.signature[:-1])
    with pytest.raises(ValueError, match="32 bytes"):
        replace(original, public_key=bytes(31))
    with pytest.raises(ValueError, match="255"):
        replace(original, context=bytes(256))
    with pytest.raises(ValueError, match="message digest"):
        replace(original, message_digest=bytes(31))
    with pytest.raises(ValueError, match="does not match"):
        replace(original, public_key_identifier=bytes(32))


@pytest.mark.parametrize("field", [2, 4, 6])
def test_parser_rejects_unknown_numeric_identifiers(field: int) -> None:
    document = cbor2.loads(_object().to_cbor())
    document[field] = 99
    with pytest.raises(FastLaneError, match="unknown"):
        SlhDsaSignatureObject.from_cbor(canonical_cbor_dumps(document))


def test_parser_rejects_unknown_fields_noncanonical_and_oversize() -> None:
    document = cbor2.loads(_object().to_cbor())
    document[11] = None
    with pytest.raises(FastLaneError, match="deterministic"):
        SlhDsaSignatureObject.from_cbor(canonical_cbor_dumps(document))

    canonical_document = cbor2.loads(_object().to_cbor())
    noncanonical = cbor2.dumps(
        {key: canonical_document[key] for key in reversed(canonical_document)},
        canonical=False,
    )
    with pytest.raises(FastLaneError, match="deterministic"):
        SlhDsaSignatureObject.from_cbor(noncanonical)

    with pytest.raises(FastLaneError, match="deterministic"):
        SlhDsaSignatureObject.from_cbor(_object().to_cbor(), maximum_size=100)


def test_parser_rejects_wrong_field_types_and_public_key_mismatch() -> None:
    document = cbor2.loads(_object().to_cbor())
    document[3] = "not bytes"
    with pytest.raises(FastLaneError, match="session ID"):
        SlhDsaSignatureObject.from_cbor(canonical_cbor_dumps(document))

    document = cbor2.loads(_object().to_cbor())
    document[10] = bytes(32)
    with pytest.raises(FastLaneError, match="does not match"):
        SlhDsaSignatureObject.from_cbor(canonical_cbor_dumps(document))


class _RecordingProvider:
    def __init__(self, result: object = True) -> None:
        self.result = result
        self.calls = 0
        self.prehash_algorithm: SlhDsaMessageDigestId | None = None
        self.message: bytes | None = None
        self.context: bytes | None = None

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
    ) -> bool:
        del parameter_set, mode, public_key, signature
        self.calls += 1
        self.prehash_algorithm = prehash_algorithm
        self.message = message
        self.context = context
        return self.result  # type: ignore[return-value]


def test_verification_is_only_claimed_through_external_provider() -> None:
    signature_object = _object(
        mode=SlhDsaSignatureMode.PREHASH,
        digest_algorithm=SlhDsaMessageDigestId.SHA512,
    )
    provider = _RecordingProvider()
    trusted_public_key = signature_object.public_key
    assert trusted_public_key is not None

    assert verify_with_provider(
        signature_object,
        MESSAGE,
        provider,
        expected_session_id=SESSION_ID,
        trusted_public_key=trusted_public_key,
    )
    assert provider.calls == 1
    assert provider.prehash_algorithm == SlhDsaMessageDigestId.SHA512
    assert provider.message == MESSAGE
    assert provider.context == bind_signing_context(SESSION_ID, b"dmoft")
    assert not verify_with_provider(
        signature_object,
        b"another message",
        provider,
        expected_session_id=SESSION_ID,
        trusted_public_key=trusted_public_key,
    )
    assert provider.calls == 1


def test_external_public_key_binding_and_provider_return_type_are_enforced() -> None:
    signature_object = _object(include_public_key=False)
    profile = signature_object.profile
    public_key = bytes(index % 251 for index in range(profile.public_key_size))
    assert verify_with_provider(
        signature_object,
        MESSAGE,
        _RecordingProvider(),
        expected_session_id=SESSION_ID,
        trusted_public_key=public_key,
    )
    assert not verify_with_provider(
        signature_object,
        MESSAGE,
        _RecordingProvider(),
        expected_session_id=SESSION_ID,
        trusted_public_key=bytes(reversed(public_key)),
    )
    with pytest.raises(TypeError, match="return bool"):
        verify_with_provider(
            signature_object,
            MESSAGE,
            _RecordingProvider(result=1),
            expected_session_id=SESSION_ID,
            trusted_public_key=public_key,
        )


def test_embedded_key_never_becomes_an_implicit_trust_anchor() -> None:
    signature_object = _object(include_public_key=True)
    provider = _RecordingProvider()
    parameters = inspect.signature(verify_with_provider).parameters

    for name in ("expected_session_id", "trusted_public_key"):
        assert parameters[name].kind == inspect.Parameter.KEYWORD_ONLY
        assert parameters[name].default is inspect.Parameter.empty
    with pytest.raises(TypeError, match="expected_session_id"):
        verify_with_provider(  # type: ignore[call-arg]
            signature_object,
            MESSAGE,
            provider,
            trusted_public_key=signature_object.public_key,
        )
    with pytest.raises(TypeError, match="trusted_public_key"):
        verify_with_provider(  # type: ignore[call-arg]
            signature_object,
            MESSAGE,
            provider,
            expected_session_id=SESSION_ID,
        )
    assert provider.calls == 0


def test_trusted_key_size_and_embedded_hint_equality_are_enforced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    signature_object = _object(include_public_key=True)
    trusted_public_key = signature_object.public_key
    assert trusted_public_key is not None
    provider = _RecordingProvider()

    for malformed in (bytes(31), bytes(33)):
        with pytest.raises(ValueError, match="exactly 32 bytes"):
            verify_with_provider(
                signature_object,
                MESSAGE,
                provider,
                expected_session_id=SESSION_ID,
                trusted_public_key=malformed,
            )
    with pytest.raises(TypeError, match="must be bytes"):
        verify_with_provider(
            signature_object,
            MESSAGE,
            provider,
            expected_session_id=SESSION_ID,
            trusted_public_key=bytearray(trusted_public_key),  # type: ignore[arg-type]
        )
    assert provider.calls == 0

    attacker_public_key = bytes(reversed(trusted_public_key))
    different_embedded_hint = replace(
        signature_object,
        public_key=attacker_public_key,
        public_key_identifier=derive_public_key_identifier(
            attacker_public_key,
            signature_object.parameter_set,
        ),
    )
    # Simulate an identifier collision so the explicit byte-for-byte hint check
    # remains independently executable instead of relying only on the digest.
    monkeypatch.setattr(
        slh_dsa_module,
        "derive_public_key_identifier",
        lambda _key, _parameter_set: different_embedded_hint.public_key_identifier,
    )
    assert not verify_with_provider(
        different_embedded_hint,
        MESSAGE,
        provider,
        expected_session_id=SESSION_ID,
        trusted_public_key=trusted_public_key,
    )
    assert provider.calls == 0


def test_verification_requires_receiver_retained_matching_session() -> None:
    signature_object = _object()
    trusted_public_key = signature_object.public_key
    assert trusted_public_key is not None
    provider = _RecordingProvider()

    with pytest.raises(ValueError, match="exactly 16 bytes"):
        verify_with_provider(
            signature_object,
            MESSAGE,
            provider,
            expected_session_id=bytes(15),
            trusted_public_key=trusted_public_key,
        )
    assert not verify_with_provider(
        signature_object,
        MESSAGE,
        provider,
        expected_session_id=bytes(reversed(SESSION_ID)),
        trusted_public_key=trusted_public_key,
    )
    assert provider.calls == 0


def test_parameter_name_and_constructor_inputs_are_strict() -> None:
    with pytest.raises(FastLaneError, match="unknown"):
        parameter_set_from_name("slh-dsa-sha2-128s")
    with pytest.raises(TypeError, match="message"):
        digest_message(bytearray(MESSAGE), SlhDsaMessageDigestId.SHA256)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="algorithm"):
        digest_message(MESSAGE, 1)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="required"):
        SlhDsaSignatureObject.create(
            parameter_set=SlhDsaParameterSetId.SHA2_128S,
            session_id=SESSION_ID,
            mode=SlhDsaSignatureMode.PURE,
            application_context=b"",
            message=MESSAGE,
            message_digest_algorithm=SlhDsaMessageDigestId.SHA256,
            signature=bytes(7_856),
        )
