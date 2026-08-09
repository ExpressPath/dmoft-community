from __future__ import annotations

from typing import TypeVar

import cbor2

from dmoft.errors import ContainerError

T = TypeVar("T")

MAXIMUM_CBOR_NESTING_DEPTH = 16
MAXIMUM_CBOR_DATA_ITEMS = 20_000
MINIMUM_CBOR_INTEGER = -(1 << 64)
MAXIMUM_CBOR_INTEGER = (1 << 64) - 1


def canonical_cbor_dumps(value: object) -> bytes:
    _validate_cbor_value(value, depth=0)
    try:
        # cbor2's canonical mode is the length-first deterministic form from
        # RFC 8949 section 4.2.3. This is the DMOFT wire representation.
        return cbor2.dumps(value, canonical=True)
    except (cbor2.CBOREncodeError, UnicodeError, ValueError, OverflowError) as error:
        raise ContainerError("object cannot be encoded as deterministic CBOR") from error


def canonical_cbor_loads(
    encoded: bytes,
    *,
    maximum_size: int,
    expected_type: type[T],
) -> T:
    if type(encoded) is not bytes:
        raise TypeError("encoded CBOR must be bytes")
    if type(maximum_size) is not int or maximum_size <= 0:
        raise ValueError("maximum CBOR size must be positive")
    if len(encoded) > maximum_size:
        raise ContainerError("CBOR object exceeds configured size limit")
    _preflight_cbor(encoded)
    try:
        value = cbor2.loads(
            encoded,
            max_depth=MAXIMUM_CBOR_NESTING_DEPTH,
            allow_indefinite=False,
            allow_duplicate_keys=False,
        )
    except (
        cbor2.CBORDecodeError,
        TypeError,
        ValueError,
        OverflowError,
        RecursionError,
    ) as error:
        raise ContainerError("object is not valid CBOR") from error
    # Exact type matching matters for ``bool`` because it subclasses ``int``.
    if type(value) is not expected_type:
        raise ContainerError(f"CBOR root must be {expected_type.__name__}")
    _validate_cbor_value(value, depth=0)
    if canonical_cbor_dumps(value) != encoded:
        raise ContainerError("CBOR is not in the required deterministic encoding")
    return value


def require_exact_integer_keys(document: dict[object, object], expected: set[int]) -> None:
    if set(document) != expected or not all(type(key) is int for key in document):
        raise ContainerError("CBOR map fields are missing or unknown")


def _validate_cbor_value(value: object, *, depth: int) -> None:
    if _count_cbor_value(value, depth=depth) > MAXIMUM_CBOR_DATA_ITEMS:
        raise ContainerError("CBOR object contains too many data items")


def _count_cbor_value(value: object, *, depth: int) -> int:
    if depth > MAXIMUM_CBOR_NESTING_DEPTH:
        raise ContainerError("CBOR nesting exceeds protocol limit")
    if value is None or type(value) in (bool, bytes, str):
        return 1
    if type(value) is int:
        if not MINIMUM_CBOR_INTEGER <= value <= MAXIMUM_CBOR_INTEGER:
            raise ContainerError("CBOR integer exceeds the protocol's 64-bit range")
        return 1
    if type(value) is list:
        count = 1
        for item in value:
            count += _count_cbor_value(item, depth=depth + 1)
            if count > MAXIMUM_CBOR_DATA_ITEMS:
                raise ContainerError("CBOR object contains too many data items")
        return count
    if type(value) is dict:
        if not all(type(key) is int for key in value):
            raise ContainerError("CBOR map keys must be integers")
        count = 1
        for key, item in value.items():
            count += _count_cbor_value(key, depth=depth + 1)
            count += _count_cbor_value(item, depth=depth + 1)
            if count > MAXIMUM_CBOR_DATA_ITEMS:
                raise ContainerError("CBOR object contains too many data items")
        return count
    raise ContainerError(f"CBOR type {type(value).__name__} is not permitted")


def _preflight_cbor(encoded: bytes) -> None:
    """Bound container fan-out before cbor2 allocates Python objects."""

    item_count = 0

    def read_argument(offset: int, additional_information: int) -> tuple[int, int]:
        if additional_information < 24:
            return additional_information, offset
        byte_lengths = {24: 1, 25: 2, 26: 4, 27: 8}
        argument_length = byte_lengths.get(additional_information)
        if argument_length is None or offset + argument_length > len(encoded):
            raise ContainerError("object is not valid CBOR")
        argument = int.from_bytes(encoded[offset : offset + argument_length], "big")
        return argument, offset + argument_length

    def scan_item(offset: int, *, depth: int) -> int:
        nonlocal item_count
        if depth > MAXIMUM_CBOR_NESTING_DEPTH or offset >= len(encoded):
            raise ContainerError("object is not valid CBOR")
        item_count += 1
        if item_count > MAXIMUM_CBOR_DATA_ITEMS:
            raise ContainerError("CBOR object contains too many data items")

        initial_byte = encoded[offset]
        offset += 1
        major_type = initial_byte >> 5
        additional_information = initial_byte & 0x1F

        if major_type == 7:
            if additional_information not in (20, 21, 22):
                raise ContainerError("CBOR simple or floating-point values are not permitted")
            return offset
        if major_type == 6:
            raise ContainerError("CBOR tags are not permitted")

        argument, offset = read_argument(offset, additional_information)
        if major_type in (0, 1):
            return offset
        if major_type in (2, 3):
            end = offset + argument
            if end > len(encoded):
                raise ContainerError("object is not valid CBOR")
            return end
        if major_type == 4:
            if item_count + argument > MAXIMUM_CBOR_DATA_ITEMS:
                raise ContainerError("CBOR object contains too many data items")
            for _ in range(argument):
                offset = scan_item(offset, depth=depth + 1)
            return offset
        if major_type == 5:
            if item_count + (2 * argument) > MAXIMUM_CBOR_DATA_ITEMS:
                raise ContainerError("CBOR object contains too many data items")
            for _ in range(argument):
                offset = scan_item(offset, depth=depth + 1)
                offset = scan_item(offset, depth=depth + 1)
            return offset
        raise ContainerError("object is not valid CBOR")

    final_offset = scan_item(0, depth=0)
    if final_offset != len(encoded):
        raise ContainerError("CBOR is not in the required deterministic encoding")
