from collections.abc import Iterable


def pack_bytes_to_symbols(data: bytes, *, bits_per_symbol: int) -> list[int]:
    """Pack bytes MSB-first into fixed-width optical symbols."""

    _validate_bits_per_symbol(bits_per_symbol)
    mask = (1 << bits_per_symbol) - 1
    symbols: list[int] = []
    bit_buffer = 0
    buffered_bits = 0

    for value in data:
        bit_buffer = (bit_buffer << 8) | value
        buffered_bits += 8
        while buffered_bits >= bits_per_symbol:
            buffered_bits -= bits_per_symbol
            symbols.append((bit_buffer >> buffered_bits) & mask)

    if buffered_bits:
        symbols.append((bit_buffer << (bits_per_symbol - buffered_bits)) & mask)
    return symbols


def unpack_symbols_to_bytes(
    symbols: Iterable[int],
    *,
    bits_per_symbol: int,
    expected_length: int | None = None,
) -> bytes:
    """Unpack fixed-width optical symbols MSB-first into bytes."""

    _validate_bits_per_symbol(bits_per_symbol)
    if expected_length is not None and expected_length < 0:
        raise ValueError("expected length cannot be negative")

    maximum_symbol = (1 << bits_per_symbol) - 1
    output = bytearray()
    bit_buffer = 0
    buffered_bits = 0

    for symbol in symbols:
        if not 0 <= symbol <= maximum_symbol:
            raise ValueError(f"symbol {symbol} does not fit in {bits_per_symbol} bits")
        bit_buffer = (bit_buffer << bits_per_symbol) | symbol
        buffered_bits += bits_per_symbol
        while buffered_bits >= 8:
            buffered_bits -= 8
            output.append((bit_buffer >> buffered_bits) & 0xFF)
            if expected_length is not None and len(output) == expected_length:
                return bytes(output)

    if expected_length is not None and len(output) != expected_length:
        raise ValueError("not enough symbols for expected byte length")
    return bytes(output)


def _validate_bits_per_symbol(bits_per_symbol: int) -> None:
    if type(bits_per_symbol) is not int or bits_per_symbol not in (1, 2, 3, 4, 8):
        raise ValueError("bits_per_symbol must be one of 1, 2, 3, 4, or 8")
