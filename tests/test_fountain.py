from __future__ import annotations

import hashlib
import random
from dataclasses import replace

import pytest

from dmoft.errors import FountainDecodeError
from dmoft.fec import (
    DMOFT_SYSTEMATIC_LT_V1,
    DMOFT_XF1,
    FountainDecoder,
    FountainEncoder,
    FountainProfile,
    coefficient_mask,
)
from dmoft.fec import fountain as fountain_module
from dmoft.protocol import DEFAULT_RESOURCE_LIMITS, ResourceLimits

SESSION_ID = bytes.fromhex("00112233445566778899aabbccddeeff")
GOLDEN_SESSION_ID = bytes(range(16))


def _decoder_for(
    encoder: FountainEncoder,
    *,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> FountainDecoder:
    return FountainDecoder(
        object_length=encoder.object_length,
        session_id=encoder.session_id,
        symbol_size=encoder.profile.symbol_size,
        source_block_count=encoder.source_block_count,
        profile=encoder.profile,
        limits=limits,
    )


def _indices(mask: int) -> tuple[int, ...]:
    return tuple(index for index in range(mask.bit_length()) if mask & (1 << index))


def test_profile_has_frozen_xf1_defaults_and_compatibility_alias() -> None:
    assert DMOFT_XF1.symbol_size == 512
    assert DMOFT_XF1.maximum_source_symbols_per_block == 1024
    assert DMOFT_SYSTEMATIC_LT_V1 is DMOFT_XF1


@pytest.mark.parametrize("symbol_size", [0, 63, 65, 4112])
def test_profile_rejects_invalid_symbol_size(symbol_size: int) -> None:
    with pytest.raises(ValueError, match="symbol size"):
        FountainProfile(symbol_size=symbol_size)


@pytest.mark.parametrize("source_symbol_count", [0, 1025])
def test_profile_rejects_invalid_source_symbol_bound(source_symbol_count: int) -> None:
    with pytest.raises(ValueError, match="source-symbol bound"):
        FountainProfile(maximum_source_symbols_per_block=source_symbol_count)


def test_encoder_rejects_empty_and_resource_excess() -> None:
    limits = replace(DEFAULT_RESOURCE_LIMITS, maximum_object_size=128)
    with pytest.raises(ValueError, match="must not be empty"):
        FountainEncoder(b"", session_id=SESSION_ID)
    with pytest.raises(ValueError, match="object exceeds"):
        FountainEncoder(bytes(129), session_id=SESSION_ID, limits=limits)
    with pytest.raises(ValueError, match="session_id"):
        FountainEncoder(b"x", session_id=b"short")


def test_balanced_source_block_partition_and_padding() -> None:
    profile = FountainProfile(symbol_size=64, maximum_source_symbols_per_block=4)
    data = bytes((index * 29) % 256 for index in range(4 * 64 + 1))
    encoder = FountainEncoder(data, session_id=SESSION_ID, profile=profile)

    assert encoder.total_source_symbol_count == 5
    assert encoder.source_block_count == 2
    assert [encoder.source_symbol_count(block) for block in range(2)] == [3, 2]
    assert encoder.systematic_symbols()[-1].data[0] == data[-1]
    assert encoder.systematic_symbols()[-1].data[1:] == bytes(63)

    decoder = _decoder_for(encoder)
    for symbol in reversed(encoder.systematic_symbols()):
        decoder.add_symbol(symbol)
    assert decoder.reconstruct() == data


def test_protocol_block_ceiling_balances_1025_symbols() -> None:
    profile = FountainProfile(symbol_size=64)
    limits = replace(DEFAULT_RESOURCE_LIMITS, maximum_symbols_per_block=1024)
    encoder = FountainEncoder(
        bytes(1024 * 64 + 1),
        session_id=SESSION_ID,
        profile=profile,
        limits=limits,
    )

    assert encoder.source_block_count == 2
    assert encoder.source_symbol_count(0) == 513
    assert encoder.source_symbol_count(1) == 512


@pytest.mark.parametrize(
    ("source_symbol_count", "expected_digest"),
    [
        (1, "783825822a6f9e62da2190e828e4c9d2576e5977e3a0b3620b092dfb9e9996fa"),
        (2, "845e3c57827b214f9bdbdf896950a84807a6af613d64ff5d0fc61e30ce82c6d4"),
        (4, "459b52f69a96c8555c0b1233dd79aa819262d1ffbef997058b6b056eb58e16b2"),
        (16, "36a31c49b1e0b0a81f79fd94860ced3f03cf6acf0686bd8cc7c3e44e62e73d1f"),
        (64, "03540655cc04de6880135a52036951368817f48955fd6e66d973f7ca7de87602"),
        (256, "edc7340d80cb0fbb7c959b0b8009622b7e8c823fdd89f7bf354c52f79fb616fc"),
        (1024, "ede22524ca8d468073ae425c1222da96ed2faea3be87f50b587d9d63b2dcc1be"),
    ],
)
def test_robust_soliton_cdf_golden_vectors(
    source_symbol_count: int,
    expected_digest: str,
) -> None:
    encoded_cdf = b"".join(
        boundary.to_bytes(16, "big")
        for boundary in fountain_module._degree_cdf(source_symbol_count)
    )
    assert hashlib.sha256(encoded_cdf).hexdigest() == expected_digest


@pytest.mark.parametrize(
    ("source_block_number", "source_symbol_count", "esi", "expected_neighbors"),
    [
        (0, 1, 1, (0,)),
        (0, 2, 2, (0, 1)),
        (0, 4, 4, (0, 1, 2, 3)),
        (0, 16, 16, (11, 14)),
        (0, 16, 17, (6, 9)),
        (7, 64, 65, (4, 7, 11, 12, 15, 17, 26, 28, 43, 45, 50)),
        (0, 256, 256, (8, 17, 23, 53, 59, 105, 110, 182, 222)),
        (0, 1024, 1024, (119, 184, 614, 621, 1015)),
        (0, 1024, 2047, (135, 689, 981)),
    ],
)
def test_coefficient_mask_golden_vectors(
    source_block_number: int,
    source_symbol_count: int,
    esi: int,
    expected_neighbors: tuple[int, ...],
) -> None:
    mask = coefficient_mask(
        session_id=GOLDEN_SESSION_ID,
        source_block_number=source_block_number,
        encoding_symbol_identifier=esi,
        source_symbol_count=source_symbol_count,
    )
    assert _indices(mask) == expected_neighbors


def test_repair_payload_golden_vector() -> None:
    profile = FountainProfile(symbol_size=64, maximum_source_symbols_per_block=16)
    source_symbols = [
        hashlib.sha256(b"src" + index.to_bytes(2, "big")).digest() * 2 for index in range(16)
    ]
    encoder = FountainEncoder(
        b"".join(source_symbols),
        session_id=GOLDEN_SESSION_ID,
        profile=profile,
    )

    repair = encoder.symbol(0, 16)
    assert repair.data.hex() == (
        "5fba785950144fde6b90956a8f96cfc4008854069a3a10b175322c0d2c2710a2"
        "5fba785950144fde6b90956a8f96cfc4008854069a3a10b175322c0d2c2710a2"
    )
    assert hashlib.sha256(repair.data).hexdigest() == (
        "e5c78473cf28d4463f8c77535f8a93fc84a2b1dc071a73a9f94c9f801446c946"
    )


def test_systematic_symbols_reconstruct_out_of_order() -> None:
    data = bytes((index * 13) % 256 for index in range(100_000))
    encoder = FountainEncoder(data, session_id=SESSION_ID)
    symbols = encoder.systematic_symbols()
    random.Random(7).shuffle(symbols)
    decoder = _decoder_for(encoder)

    for symbol in symbols:
        decoder.add_symbol(symbol)

    assert decoder.can_recover_object
    assert decoder.estimated_progress == 1.0
    assert decoder.reconstruct() == data


def test_repair_only_decoding_exercises_highest_pivot_elimination() -> None:
    profile = FountainProfile(symbol_size=64, maximum_source_symbols_per_block=16)
    data = bytes((index * 17) % 256 for index in range(16 * 64))
    encoder = FountainEncoder(data, session_id=GOLDEN_SESSION_ID, profile=profile)
    decoder = _decoder_for(encoder)

    for esi in range(16, 32):
        assert decoder.add_symbol(encoder.symbol(0, esi))

    assert decoder.accepted_symbol_count == 16
    assert decoder.can_recover_object
    assert decoder.reconstruct() == data


def test_repair_symbols_recover_dropped_systematic_symbols() -> None:
    data = bytes((index * 31) % 256 for index in range(45_000))
    encoder = FountainEncoder(data, session_id=SESSION_ID)
    decoder = _decoder_for(encoder)

    for symbol in encoder.systematic_symbols():
        if symbol.encoding_symbol_identifier % 3:
            decoder.add_symbol(symbol)

    repair_index = 0
    while not decoder.can_recover_object and repair_index < 128:
        for block_number in range(encoder.source_block_count):
            if decoder.can_recover_object:
                break
            first_repair = encoder.source_symbol_count(block_number)
            decoder.add_symbol(encoder.symbol(block_number, first_repair + repair_index))
        repair_index += 1

    assert decoder.can_recover_object
    assert decoder.reconstruct() == data
    assert repair_index < 128


def test_coefficient_generation_is_deterministic_and_systematic() -> None:
    arguments = {
        "session_id": SESSION_ID,
        "source_block_number": 3,
        "encoding_symbol_identifier": 99,
        "source_symbol_count": 32,
    }

    assert coefficient_mask(**arguments) == coefficient_mask(**arguments)
    assert coefficient_mask(
        session_id=SESSION_ID,
        source_block_number=0,
        encoding_symbol_identifier=5,
        source_symbol_count=32,
    ) == (1 << 5)


def test_coefficient_generation_accepts_wire_boundaries() -> None:
    mask = coefficient_mask(
        session_id=SESSION_ID,
        source_block_number=0xFFFF,
        encoding_symbol_identifier=0xFFFFFFFF,
        source_symbol_count=1024,
    )
    assert 1 <= mask.bit_count() <= 1024
    assert mask.bit_length() <= 1024


@pytest.mark.parametrize(
    "arguments",
    [
        {"session_id": b"short"},
        {"source_block_number": -1},
        {"source_block_number": 0x10000},
        {"encoding_symbol_identifier": -1},
        {"encoding_symbol_identifier": 0x1_0000_0000},
        {"source_symbol_count": 0},
        {"source_symbol_count": 1025},
    ],
)
def test_coefficient_generation_rejects_malformed_parameters(
    arguments: dict[str, int | bytes],
) -> None:
    valid: dict[str, int | bytes] = {
        "session_id": SESSION_ID,
        "source_block_number": 0,
        "encoding_symbol_identifier": 16,
        "source_symbol_count": 16,
    }
    valid.update(arguments)
    with pytest.raises(ValueError):
        coefficient_mask(**valid)  # type: ignore[arg-type]


def test_decoder_rejects_inconsistent_duplicate_equation() -> None:
    encoder = FountainEncoder(b"inconsistency", session_id=SESSION_ID)
    decoder = _decoder_for(encoder)
    symbol = encoder.symbol(0, 0)
    assert decoder.add_symbol(symbol)
    corrupted = replace(symbol, data=bytes([symbol.data[0] ^ 1]) + symbol.data[1:])

    with pytest.raises(FountainDecodeError, match="inconsistent"):
        decoder.add_symbol(corrupted)


def test_decoder_deduplicates_and_enforces_processed_symbol_limit() -> None:
    encoder = FountainEncoder(b"one symbol", session_id=SESSION_ID)
    decoder = _decoder_for(encoder)
    symbol = encoder.symbol(0, 0)
    assert decoder.add_symbol(symbol)
    for _ in range(63):
        assert not decoder.add_symbol(symbol)

    assert decoder.accepted_symbol_count == 1
    with pytest.raises(FountainDecodeError, match="processed-symbol limit"):
        decoder.add_symbol(symbol)


def test_decoder_honors_custom_processed_symbol_limit() -> None:
    encoder = FountainEncoder(b"one symbol", session_id=SESSION_ID)
    limits = replace(DEFAULT_RESOURCE_LIMITS, maximum_processed_symbols_per_block=2)
    decoder = FountainDecoder(
        object_length=encoder.object_length,
        session_id=encoder.session_id,
        symbol_size=encoder.profile.symbol_size,
        source_block_count=encoder.source_block_count,
        profile=encoder.profile,
        limits=limits,
    )
    symbol = encoder.symbol(0, 0)

    assert decoder.add_symbol(symbol)
    assert not decoder.add_symbol(symbol)
    with pytest.raises(FountainDecodeError, match="processed-symbol limit"):
        decoder.add_symbol(symbol)


def test_decoder_rejects_processed_budget_smaller_than_source_block() -> None:
    limits = replace(DEFAULT_RESOURCE_LIMITS, maximum_processed_symbols_per_block=3)

    with pytest.raises(ValueError, match="processed-symbol limit"):
        FountainDecoder(
            object_length=4 * 512,
            session_id=SESSION_ID,
            symbol_size=512,
            source_block_count=1,
            limits=limits,
        )


def test_decoder_refuses_early_reconstruction_and_dependent_count() -> None:
    encoder = FountainEncoder(bytes(5000), session_id=SESSION_ID)
    decoder = _decoder_for(encoder)
    symbol = encoder.symbol(0, 0)
    assert decoder.add_symbol(symbol)
    assert not decoder.add_symbol(symbol)
    assert decoder.accepted_symbol_count == 1

    with pytest.raises(FountainDecodeError, match="not enough"):
        decoder.reconstruct()


def test_decoder_rejects_invalid_transmission_information() -> None:
    with pytest.raises(ValueError, match="object length"):
        FountainDecoder(
            object_length=0,
            session_id=SESSION_ID,
            symbol_size=512,
            source_block_count=1,
        )
    with pytest.raises(ValueError, match="number of source symbols"):
        FountainDecoder(
            object_length=1,
            session_id=SESSION_ID,
            symbol_size=512,
            source_block_count=2,
        )
    with pytest.raises(ValueError, match="does not match"):
        FountainDecoder(
            object_length=1,
            session_id=SESSION_ID,
            symbol_size=64,
            source_block_count=1,
        )


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        ({"source_block_number": 1}, "source block number"),
        ({"encoding_symbol_identifier": -1}, "encoding symbol identifier"),
        ({"encoding_symbol_identifier": 0x1_0000_0000}, "encoding symbol identifier"),
        ({"source_symbol_count": 1}, "balanced partition"),
        ({"symbol_size": 128}, "symbol size"),
        ({"data": bytes(63)}, "symbol size"),
    ],
)
def test_decoder_rejects_malformed_symbol(
    mutation: dict[str, int | bytes],
    message: str,
) -> None:
    profile = FountainProfile(symbol_size=64, maximum_source_symbols_per_block=4)
    encoder = FountainEncoder(bytes(128), session_id=SESSION_ID, profile=profile)
    decoder = _decoder_for(encoder)
    malformed = replace(encoder.symbol(0, 0), **mutation)  # type: ignore[arg-type]

    with pytest.raises(FountainDecodeError, match=message):
        decoder.add_symbol(malformed)


def test_decoder_rejects_block_larger_than_local_limit() -> None:
    profile = FountainProfile(symbol_size=64, maximum_source_symbols_per_block=16)
    limits = replace(DEFAULT_RESOURCE_LIMITS, maximum_symbols_per_block=4)
    with pytest.raises(ValueError, match="configured resource limit"):
        FountainDecoder(
            object_length=5 * 64,
            session_id=SESSION_ID,
            symbol_size=64,
            source_block_count=1,
            profile=profile,
            limits=limits,
        )
