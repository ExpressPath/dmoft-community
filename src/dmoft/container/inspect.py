from __future__ import annotations

from dataclasses import dataclass

from dmoft.container.cbor import (
    canonical_cbor_loads,
    require_exact_integer_keys,
)
from dmoft.errors import ContainerError
from dmoft.protocol import DEFAULT_RESOURCE_LIMITS, ResourceLimits

_CONTAINER_MAGIC = "DMOFT-CONTAINER"
_CONTAINER_VERSION = 1
_CONTEXT_MAGIC = "DMOFT-CONTEXT"
_CONTEXT_VERSION = 1


@dataclass(frozen=True, slots=True)
class PublicContainerInformation:
    session_id: bytes
    request_digest: bytes
    receiver_key_identifier: bytes
    crypto_suite: int
    chunk_size: int
    chunk_count: int
    padded_payload_size: int


def inspect_public_container(
    encoded_container: bytes,
    *,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> PublicContainerInformation:
    """Parse only bounded public routing fields; this does not authenticate the container."""

    maximum_size = limits.maximum_object_size + limits.maximum_manifest_size + (1024 * 1024)
    document = canonical_cbor_loads(
        encoded_container,
        maximum_size=maximum_size,
        expected_type=dict,
    )
    require_exact_integer_keys(document, set(range(9)))
    if (
        type(document[0]) is not str
        or document[0] != _CONTAINER_MAGIC
        or type(document[1]) is not int
        or document[1] != _CONTAINER_VERSION
    ):
        raise ContainerError("container magic or version is unsupported")
    context = document[2]
    if type(context) is not dict:
        raise ContainerError("container public context must be a CBOR map")
    require_exact_integer_keys(context, set(range(10)))
    if (
        type(context[0]) is not str
        or context[0] != _CONTEXT_MAGIC
        or type(context[1]) is not int
        or context[1] != _CONTEXT_VERSION
    ):
        raise ContainerError("public context magic or version is unsupported")
    session_id = _bytes(context[2], 16, "session ID")
    request_digest = _bytes(context[3], 32, "request digest")
    receiver_key_identifier = _bytes(context[4], 32, "receiver key identifier")
    crypto_suite = _uint(context[5], 16, "crypto suite")
    chunk_size = _uint(context[6], 32, "chunk size")
    chunk_count = _uint(context[7], 32, "chunk count")
    padded_payload_size = _uint(context[8], 64, "padded payload size")
    if _uint(context[9], 16, "key schedule version") != 1:
        raise ContainerError("public key schedule version is unsupported")
    if not 1 <= chunk_size <= limits.maximum_chunk_size:
        raise ContainerError("public chunk size exceeds configured limit")
    if not 1 <= chunk_count <= limits.maximum_chunk_count:
        raise ContainerError("public chunk count exceeds configured limit")
    if not 0 <= padded_payload_size <= limits.maximum_object_size:
        raise ContainerError("public padded payload size exceeds configured limit")
    return PublicContainerInformation(
        session_id=session_id,
        request_digest=request_digest,
        receiver_key_identifier=receiver_key_identifier,
        crypto_suite=crypto_suite,
        chunk_size=chunk_size,
        chunk_count=chunk_count,
        padded_payload_size=padded_payload_size,
    )


def _bytes(value: object, length: int, name: str) -> bytes:
    if type(value) is not bytes or len(value) != length:
        raise ContainerError(f"public {name} must be a {length}-byte string")
    return value


def _uint(value: object, bits: int, name: str) -> int:
    if type(value) is not int or not 0 <= value < (1 << bits):
        raise ContainerError(f"public {name} must fit in {bits} bits")
    return value
