import hashlib
from concurrent.futures import ThreadPoolExecutor

import pytest

from dmoft.errors import FrameCapacityError, UncorrectableFrameError
from dmoft.fec import (
    DMOFT_RS_240_200,
    ReedSolomonProfile,
    decode_inner_fec,
    encode_inner_fec,
)


@pytest.mark.parametrize("length", [0, 1, 199, 200, 201, 8400])
def test_inner_fec_round_trip(length: int) -> None:
    payload = bytes((index * 29) % 256 for index in range(length))

    encoded = encode_inner_fec(payload, encoded_capacity=10_080)
    decoded = decode_inner_fec(encoded, payload_length=length)

    assert decoded.payload == payload
    assert len(encoded) == DMOFT_RS_240_200.encoded_length(length)


def test_inner_fec_repairs_errors_and_known_erasures() -> None:
    payload = bytes((index * 7) % 256 for index in range(400))
    encoded = bytearray(encode_inner_fec(payload))
    erasures = {0, 2, 4, 6, 8, 10}
    errors = {1, 3, 5, 7}
    for position in erasures | errors:
        encoded[position] ^= 0xA5

    decoded = decode_inner_fec(
        bytes(encoded),
        payload_length=len(payload),
        erasure_positions=erasures,
    )

    assert decoded.payload == payload
    assert decoded.erasure_symbol_count == len(erasures)
    assert decoded.corrected_symbol_count >= len(erasures | errors)


def test_rs_240_200_matches_frozen_conformance_vector() -> None:
    message = bytes(range(200))

    codeword = encode_inner_fec(message)

    assert DMOFT_RS_240_200.codeword_bytes == 240
    assert DMOFT_RS_240_200.mother_codeword_bytes == 255
    assert DMOFT_RS_240_200.mother_data_bytes == 215
    assert DMOFT_RS_240_200.shortening_bytes == 15
    assert DMOFT_RS_240_200.primitive_polynomial == 0x11D
    assert DMOFT_RS_240_200.generator == 2
    assert DMOFT_RS_240_200.first_consecutive_root == 0
    assert codeword[:200] == message
    assert codeword[200:].hex() == (
        "ded72d5d6635c0cae04f8dc8bda334343e879309ab6c0b99ed167bf802db9be4c3564f5272dba9f4"
    )
    assert hashlib.sha256(codeword).hexdigest() == (
        "2b381b309e40df672bc0b9ea67d2cd5351eb8d7a8666bfdb8b3e4da4a4321290"
    )


def test_rs_240_200_repairs_exact_mixed_correction_bound() -> None:
    payload = bytes(range(200))
    encoded = bytearray(encode_inner_fec(payload))
    erasures = set(range(20))
    unknown_errors = set(range(20, 30))
    for position in erasures | unknown_errors:
        encoded[position] ^= 0x5A

    decoded = decode_inner_fec(
        bytes(encoded),
        payload_length=len(payload),
        erasure_positions=erasures,
    )

    assert decoded.payload == payload
    assert decoded.corrected_symbol_count == 30


def test_rs_240_200_rejects_damage_beyond_mixed_correction_bound() -> None:
    payload = bytes(range(200))
    encoded = bytearray(encode_inner_fec(payload))
    erasures = set(range(20))
    unknown_errors = set(range(20, 31))
    for position in erasures | unknown_errors:
        encoded[position] ^= 0x5A

    with pytest.raises(UncorrectableFrameError, match="not correctable"):
        decode_inner_fec(
            bytes(encoded),
            payload_length=len(payload),
            erasure_positions=erasures,
        )


def test_reedsolo_access_is_safe_across_concurrent_field_profiles() -> None:
    alternate = ReedSolomonProfile(primitive_polynomial=0x11B, generator=3)
    jobs = [DMOFT_RS_240_200, alternate] * 16

    def round_trip(profile: ReedSolomonProfile) -> bool:
        payload = bytes((index * profile.generator) % 256 for index in range(200))
        encoded = encode_inner_fec(payload, profile=profile)
        return (
            decode_inner_fec(
                encoded,
                payload_length=len(payload),
                profile=profile,
            ).payload
            == payload
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        assert all(executor.map(round_trip, jobs))


def test_interleaving_spreads_a_contiguous_burst_between_blocks() -> None:
    payload = bytes(range(200)) * 4
    encoded = bytearray(encode_inner_fec(payload))
    erasures = set(range(80))
    for position in erasures:
        encoded[position] = 0

    assert (
        decode_inner_fec(
            bytes(encoded),
            payload_length=len(payload),
            erasure_positions=erasures,
        ).payload
        == payload
    )


def test_inner_fec_rejects_capacity_and_uncorrectable_damage() -> None:
    with pytest.raises(FrameCapacityError):
        encode_inner_fec(bytes(8401), encoded_capacity=10_080)

    payload = bytes(range(200))
    encoded = bytearray(encode_inner_fec(payload))
    erasures = set(range(41))
    with pytest.raises(UncorrectableFrameError, match="erasures"):
        decode_inner_fec(
            bytes(encoded),
            payload_length=len(payload),
            erasure_positions=erasures,
        )


def test_inner_fec_rejects_invalid_erasure_positions() -> None:
    encoded = encode_inner_fec(bytes(range(200)))

    with pytest.raises(ValueError, match="unique"):
        decode_inner_fec(encoded, payload_length=200, erasure_positions=[1, 1])
    with pytest.raises(ValueError, match="outside"):
        decode_inner_fec(encoded, payload_length=200, erasure_positions=[-1])
    with pytest.raises(TypeError, match="integers"):
        decode_inner_fec(encoded, payload_length=200, erasure_positions=[True])
