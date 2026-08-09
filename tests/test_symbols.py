import pytest

from dmoft.optical import pack_bytes_to_symbols, unpack_symbols_to_bytes


@pytest.mark.parametrize("bits_per_symbol", [1, 2, 4, 8])
def test_symbol_pack_round_trip(bits_per_symbol: int) -> None:
    payload = bytes(range(256))

    symbols = pack_bytes_to_symbols(payload, bits_per_symbol=bits_per_symbol)
    recovered = unpack_symbols_to_bytes(
        symbols,
        bits_per_symbol=bits_per_symbol,
        expected_length=len(payload),
    )

    assert recovered == payload


def test_rejects_out_of_range_symbol() -> None:
    with pytest.raises(ValueError, match="does not fit"):
        unpack_symbols_to_bytes([4], bits_per_symbol=2)


def test_padding_and_expected_length_validation() -> None:
    symbols = pack_bytes_to_symbols(b"\xff", bits_per_symbol=4)
    assert unpack_symbols_to_bytes([*symbols, 0], bits_per_symbol=4, expected_length=1) == b"\xff"
    with pytest.raises(ValueError, match="not enough symbols"):
        unpack_symbols_to_bytes([1], bits_per_symbol=2, expected_length=1)
    with pytest.raises(ValueError, match="cannot be negative"):
        unpack_symbols_to_bytes([], bits_per_symbol=2, expected_length=-1)


@pytest.mark.parametrize("bits_per_symbol", [0, 3, 16])
def test_rejects_unsupported_symbol_width(bits_per_symbol: int) -> None:
    with pytest.raises(ValueError, match="divide one byte"):
        pack_bytes_to_symbols(b"x", bits_per_symbol=bits_per_symbol)
