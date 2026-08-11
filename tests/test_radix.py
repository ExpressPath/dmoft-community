import pytest

from dmoft.optical.radix import (
    RadixBlockProfile,
    decode_radix_symbols_to_bytes,
    encode_bytes_to_radix_symbols,
    erased_radix_symbols_to_byte_positions,
)


@pytest.mark.parametrize("radix", (2, 3, 4, 6, 8, 12, 16))
@pytest.mark.parametrize("length", (0, 1, 7, 16, 17, 31, 32, 35))
def test_arbitrary_radix_round_trip(radix: int, length: int) -> None:
    data = bytes((index * 37 + 11) % 256 for index in range(length))
    profile = RadixBlockProfile(radix=radix, block_bytes=16)

    symbols = encode_bytes_to_radix_symbols(data, profile)

    assert (
        decode_radix_symbols_to_bytes(symbols, expected_length=len(data), profile=profile) == data
    )
    assert all(0 <= symbol < radix for symbol in symbols)


def test_radix_decoder_rejects_non_canonical_block() -> None:
    profile = RadixBlockProfile(radix=6, block_bytes=1)
    # 256 is representable by four base-six digits but not by one byte.
    non_canonical = [1, 1, 0, 4]

    with pytest.raises(ValueError, match="non-canonical"):
        decode_radix_symbols_to_bytes(non_canonical, expected_length=1, profile=profile)


def test_radix_erasure_is_contained_to_bounded_byte_block() -> None:
    profile = RadixBlockProfile(radix=6, block_bytes=4)
    first_block_symbols = profile.full_block_digits

    assert erased_radix_symbols_to_byte_positions(
        (first_block_symbols,), expected_length=10, profile=profile
    ) == (4, 5, 6, 7)


def test_radix_decoder_rejects_extra_symbols() -> None:
    profile = RadixBlockProfile(radix=6, block_bytes=4)
    symbols = encode_bytes_to_radix_symbols(b"test", profile)

    with pytest.raises(ValueError, match="extra"):
        decode_radix_symbols_to_bytes([*symbols, 0], expected_length=4, profile=profile)
