from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass
from threading import RLock

from reedsolo import ReedSolomonError, RSCodec  # type: ignore[import-untyped]

from dmoft.errors import FrameCapacityError, UncorrectableFrameError


@dataclass(frozen=True, slots=True)
class ReedSolomonProfile:
    """Fully specified systematic shortened Reed-Solomon byte code."""

    data_bytes: int = 200
    parity_bytes: int = 40
    field_exponent: int = 8
    primitive_polynomial: int = 0x11D
    generator: int = 2
    first_consecutive_root: int = 0

    def __post_init__(self) -> None:
        if self.data_bytes <= 0 or self.parity_bytes <= 0:
            raise ValueError("Reed-Solomon dimensions must be positive")
        if self.field_exponent != 8:
            raise ValueError("the DMOFT inner code uses byte symbols in GF(256)")
        if self.codeword_bytes > self.mother_codeword_bytes:
            raise ValueError(f"GF(256) codeword cannot exceed {self.mother_codeword_bytes} symbols")

    @property
    def codeword_bytes(self) -> int:
        return self.data_bytes + self.parity_bytes

    @property
    def mother_codeword_bytes(self) -> int:
        return (1 << self.field_exponent) - 1

    @property
    def mother_data_bytes(self) -> int:
        return self.mother_codeword_bytes - self.parity_bytes

    @property
    def shortening_bytes(self) -> int:
        return self.mother_codeword_bytes - self.codeword_bytes

    def block_count(self, payload_length: int) -> int:
        if payload_length < 0:
            raise ValueError("payload length cannot be negative")
        if payload_length == 0:
            return 0
        return (payload_length + self.data_bytes - 1) // self.data_bytes

    def encoded_length(self, payload_length: int) -> int:
        return self.block_count(payload_length) * self.codeword_bytes

    def maximum_payload_for_capacity(self, encoded_capacity: int) -> int:
        if encoded_capacity < 0:
            raise ValueError("encoded capacity cannot be negative")
        return (encoded_capacity // self.codeword_bytes) * self.data_bytes


DMOFT_RS_240_200 = ReedSolomonProfile()

# reedsolo 1.7.0 swaps module-global Galois-field tables in both RSCodec construction
# and codec calls. Serialize access so future profiles and concurrent camera workers
# cannot race even though the frozen MVP profile currently uses only one table set.
_REEDSOLO_LOCK = RLock()
_CODECS: dict[ReedSolomonProfile, RSCodec] = {}


@dataclass(frozen=True, slots=True)
class InnerDecodeResult:
    payload: bytes
    corrected_symbol_count: int
    erasure_symbol_count: int
    block_count: int


def encode_inner_fec(
    payload: bytes,
    *,
    encoded_capacity: int | None = None,
    profile: ReedSolomonProfile = DMOFT_RS_240_200,
) -> bytes:
    """Encode padded shortened RS blocks and interleave them column-major."""

    payload = bytes(payload)
    encoded_length = profile.encoded_length(len(payload))
    if encoded_capacity is not None and encoded_length > encoded_capacity:
        maximum = profile.maximum_payload_for_capacity(encoded_capacity)
        raise FrameCapacityError(
            f"payload needs {encoded_length} encoded bytes; capacity is {encoded_capacity} "
            f"({maximum} source bytes maximum)"
        )
    if not payload:
        return b""

    codewords: list[bytes] = []
    with _REEDSOLO_LOCK:
        codec = _codec(profile)
        for offset in range(0, len(payload), profile.data_bytes):
            block = payload[offset : offset + profile.data_bytes]
            padded = block.ljust(profile.data_bytes, b"\x00")
            encoded = bytes(codec.encode(padded))
            if len(encoded) != profile.codeword_bytes:
                raise AssertionError("Reed-Solomon encoder returned an unexpected codeword size")
            codewords.append(encoded)
    return _interleave(codewords, profile.codeword_bytes)


def decode_inner_fec(
    encoded: bytes,
    *,
    payload_length: int,
    erasure_positions: Collection[int] = (),
    profile: ReedSolomonProfile = DMOFT_RS_240_200,
) -> InnerDecodeResult:
    """Deinterleave and decode RS blocks using known byte erasures."""

    encoded = bytes(encoded)
    expected_length = profile.encoded_length(payload_length)
    if len(encoded) != expected_length:
        raise UncorrectableFrameError(
            f"inner-FEC length mismatch: expected {expected_length}, observed {len(encoded)}"
        )
    supplied_positions = tuple(erasure_positions)
    if any(type(position) is not int for position in supplied_positions):
        raise TypeError("erasure positions must be integers")
    if len(set(supplied_positions)) != len(supplied_positions):
        raise ValueError("erasure positions must be unique")
    if any(position < 0 or position >= len(encoded) for position in supplied_positions):
        raise ValueError("erasure position is outside the encoded payload")
    if not encoded:
        return InnerDecodeResult(b"", 0, 0, 0)

    block_count = profile.block_count(payload_length)
    codewords = _deinterleave(encoded, block_count, profile.codeword_bytes)
    erasures_by_block: list[list[int]] = [[] for _ in range(block_count)]
    for interleaved_position in sorted(supplied_positions):
        codeword_position, block_index = divmod(interleaved_position, block_count)
        erasures_by_block[block_index].append(codeword_position)

    decoded_blocks: list[bytes] = []
    corrected_count = 0
    with _REEDSOLO_LOCK:
        codec = _codec(profile)
        for block_index, codeword in enumerate(codewords):
            block_erasures = erasures_by_block[block_index]
            if len(block_erasures) > profile.parity_bytes:
                raise UncorrectableFrameError(
                    f"RS block {block_index} contains {len(block_erasures)} erasures; "
                    f"maximum is {profile.parity_bytes}"
                )
            try:
                decoded, _, errata_positions = codec.decode(
                    codeword,
                    erase_pos=block_erasures or None,
                    only_erasures=False,
                )
            except ReedSolomonError as error:
                raise UncorrectableFrameError(
                    f"RS block {block_index} is not correctable: {error}"
                ) from error
            decoded_blocks.append(bytes(decoded))
            corrected_count += len(errata_positions)

    payload = b"".join(decoded_blocks)[:payload_length]
    return InnerDecodeResult(
        payload=payload,
        corrected_symbol_count=corrected_count,
        erasure_symbol_count=len(supplied_positions),
        block_count=block_count,
    )


def _codec(profile: ReedSolomonProfile) -> RSCodec:
    """Return a cached codec; caller must hold ``_REEDSOLO_LOCK``."""

    codec = _CODECS.get(profile)
    if codec is None:
        codec = RSCodec(
            nsym=profile.parity_bytes,
            nsize=profile.codeword_bytes,
            fcr=profile.first_consecutive_root,
            prim=profile.primitive_polynomial,
            generator=profile.generator,
            c_exp=profile.field_exponent,
            single_gen=True,
        )
        _CODECS[profile] = codec
    return codec


def _interleave(codewords: list[bytes], codeword_bytes: int) -> bytes:
    return bytes(
        codewords[block_index][position]
        for position in range(codeword_bytes)
        for block_index in range(len(codewords))
    )


def _deinterleave(encoded: bytes, block_count: int, codeword_bytes: int) -> list[bytes]:
    blocks = [bytearray(codeword_bytes) for _ in range(block_count)]
    for interleaved_position, value in enumerate(encoded):
        codeword_position, block_index = divmod(interleaved_position, block_count)
        blocks[block_index][codeword_position] = value
    return [bytes(block) for block in blocks]
