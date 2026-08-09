from dataclasses import replace

import cbor2
import pytest
import zstandard

from dmoft.container.cbor import (
    MAXIMUM_CBOR_DATA_ITEMS,
    canonical_cbor_dumps,
    canonical_cbor_loads,
)
from dmoft.container.compression import compress_if_beneficial, decompress_bounded
from dmoft.container.models import (
    ExpectedOutputBehavior,
    FileManifest,
    PermissionPolicy,
)
from dmoft.errors import ContainerError
from dmoft.protocol import CompressionId


def test_canonical_cbor_rejects_noncanonical_and_unknown_types() -> None:
    encoded = canonical_cbor_dumps({0: b"x", 1: [1, 2, 3]})
    assert canonical_cbor_loads(encoded, maximum_size=100, expected_type=dict)[0] == b"x"

    with pytest.raises(ContainerError, match="deterministic"):
        canonical_cbor_loads(b"\x18\x00", maximum_size=10, expected_type=int)
    with pytest.raises(ContainerError, match="not permitted"):
        canonical_cbor_dumps({0: 1.5})


@pytest.mark.parametrize(
    "encoded",
    [
        b"\xa2\x00\x01\x00\x02",  # Duplicate map key.
        b"\x9f\x01\xff",  # Indefinite-length array.
        b"\x01\x02",  # Trailing top-level data item.
    ],
)
def test_canonical_cbor_rejects_ambiguous_encodings(encoded: bytes) -> None:
    with pytest.raises(ContainerError):
        canonical_cbor_loads(encoded, maximum_size=32, expected_type=dict)


def test_canonical_cbor_rejects_boolean_keys_and_bignums() -> None:
    with pytest.raises(ContainerError, match="keys must be integers"):
        canonical_cbor_dumps({True: 1})
    with pytest.raises(ContainerError, match="root must be int"):
        canonical_cbor_loads(b"\xf5", maximum_size=1, expected_type=int)
    with pytest.raises(ContainerError, match="64-bit"):
        canonical_cbor_dumps({0: 1 << 64})
    with pytest.raises(TypeError, match="must be bytes"):
        canonical_cbor_loads(bytearray(b"\x00"), maximum_size=1, expected_type=int)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="positive"):
        canonical_cbor_loads(b"\x00", maximum_size=True, expected_type=int)


def test_canonical_cbor_preflight_limits_container_fanout() -> None:
    excessive_array = [None] * MAXIMUM_CBOR_DATA_ITEMS
    encoded = cbor2.dumps(excessive_array, canonical=True)

    with pytest.raises(ContainerError, match="too many"):
        canonical_cbor_dumps(excessive_array)
    with pytest.raises(ContainerError, match="too many"):
        canonical_cbor_loads(
            encoded,
            maximum_size=len(encoded),
            expected_type=list,
        )
    with pytest.raises(ContainerError, match="tags are not permitted"):
        canonical_cbor_loads(b"\xc0\x61x", maximum_size=3, expected_type=str)


def test_compression_round_trip_and_ratio_limit() -> None:
    data = b"structured context " * 5000
    result = compress_if_beneficial(data, zstd_allowed=True)
    assert result.algorithm == CompressionId.ZSTD
    assert (
        decompress_bounded(
            result.payload,
            algorithm=result.algorithm,
            expected_size=len(data),
            maximum_size=len(data),
            maximum_ratio=5000,
        )
        == data
    )
    with pytest.raises(ContainerError, match="ratio"):
        decompress_bounded(
            result.payload,
            algorithm=result.algorithm,
            expected_size=len(data),
            maximum_size=len(data),
            maximum_ratio=2,
        )


def test_decompression_rejects_trailing_frames_and_declared_size_mismatch() -> None:
    data = b"compressible data " * 100
    result = compress_if_beneficial(data, zstd_allowed=True)
    assert result.algorithm == CompressionId.ZSTD

    with pytest.raises(ContainerError, match="malformed"):
        decompress_bounded(
            result.payload + result.payload,
            algorithm=CompressionId.ZSTD,
            expected_size=len(data),
            maximum_size=len(data),
            maximum_ratio=100,
        )
    with pytest.raises(ContainerError, match="content size"):
        decompress_bounded(
            result.payload,
            algorithm=CompressionId.ZSTD,
            expected_size=len(data) - 1,
            maximum_size=len(data),
            maximum_ratio=100,
        )


def test_decompression_rejects_boolean_algorithm_and_compressed_empty_payload() -> None:
    with pytest.raises(TypeError, match="boolean"):
        compress_if_beneficial(b"payload", zstd_allowed=1)  # type: ignore[arg-type]
    with pytest.raises(ContainerError, match="unsupported"):
        decompress_bounded(
            b"payload",
            algorithm=False,  # type: ignore[arg-type]
            expected_size=1,
            maximum_size=1,
            maximum_ratio=10,
        )
    with pytest.raises(ContainerError, match="empty"):
        decompress_bounded(
            zstandard.ZstdCompressor().compress(b""),
            algorithm=CompressionId.ZSTD,
            expected_size=0,
            maximum_size=1,
            maximum_ratio=10,
        )


def test_manifest_canonical_round_trip() -> None:
    manifest = FileManifest(
        logical_file_name="context.cbor",
        media_type="application/cbor",
        original_file_size=1000,
        compressed_payload_size=500,
        padded_payload_size=4096,
        compression_algorithm=CompressionId.ZSTD,
        chunk_size=1024,
        chunk_count=4,
        plaintext_digest=bytes(range(32)),
        application_profile="ai-context",
        sender_identifier=None,
        creation_time=100,
        expiration_time=200,
        permission_policy=PermissionPolicy.USER_CONFIRMATION_REQUIRED,
        expected_output_behavior=ExpectedOutputBehavior.SAVE_FILE,
    )

    assert FileManifest.from_cbor(manifest.to_cbor()) == manifest


def test_manifest_rejects_path_traversal() -> None:
    manifest = FileManifest(
        logical_file_name="../secret.txt",
        media_type="text/plain",
        original_file_size=1,
        compressed_payload_size=1,
        padded_payload_size=1,
        compression_algorithm=CompressionId.NONE,
        chunk_size=1024,
        chunk_count=1,
        plaintext_digest=bytes(32),
        application_profile="file",
        sender_identifier=None,
        creation_time=100,
        expiration_time=200,
        permission_policy=PermissionPolicy.USER_CONFIRMATION_REQUIRED,
        expected_output_behavior=ExpectedOutputBehavior.SAVE_FILE,
    )

    with pytest.raises(ContainerError, match="directory"):
        manifest.validate()


@pytest.mark.parametrize("file_name", ["CON.txt", "invoice.txt. ", "safe\u202eevil.txt"])
def test_manifest_rejects_unsafe_platform_file_names(file_name: str) -> None:
    manifest = FileManifest(
        logical_file_name=file_name,
        media_type="text/plain",
        original_file_size=1,
        compressed_payload_size=1,
        padded_payload_size=1,
        compression_algorithm=CompressionId.NONE,
        chunk_size=1024,
        chunk_count=1,
        plaintext_digest=bytes(32),
        application_profile="file",
        sender_identifier=None,
        creation_time=100,
        expiration_time=200,
        permission_policy=PermissionPolicy.USER_CONFIRMATION_REQUIRED,
        expected_output_behavior=ExpectedOutputBehavior.SAVE_FILE,
    )

    with pytest.raises(ContainerError):
        manifest.validate()


def test_manifest_rejects_coercive_field_types_and_size_inconsistency() -> None:
    manifest = FileManifest(
        logical_file_name="safe.txt",
        media_type="text/plain",
        original_file_size=1,
        compressed_payload_size=1,
        padded_payload_size=1,
        compression_algorithm=CompressionId.NONE,
        chunk_size=1024,
        chunk_count=1,
        plaintext_digest=bytes(32),
        application_profile="file",
        sender_identifier=None,
        creation_time=100,
        expiration_time=200,
        permission_policy=PermissionPolicy.USER_CONFIRMATION_REQUIRED,
        expected_output_behavior=ExpectedOutputBehavior.SAVE_FILE,
    )
    document = cbor2.loads(manifest.to_cbor())
    document[3] = True
    with pytest.raises(ContainerError, match="integer"):
        FileManifest.from_cbor(cbor2.dumps(document, canonical=True))

    document = cbor2.loads(manifest.to_cbor())
    document[0] = True
    with pytest.raises(ContainerError, match="version"):
        FileManifest.from_cbor(cbor2.dumps(document, canonical=True))

    inconsistent = replace(manifest, compressed_payload_size=0)
    with pytest.raises(ContainerError, match="sizes are inconsistent"):
        inconsistent.validate()
    with pytest.raises(ContainerError, match="compression algorithm"):
        replace(manifest, compression_algorithm=False).validate()  # type: ignore[arg-type]
    with pytest.raises(ContainerError, match="permission policy"):
        replace(manifest, permission_policy=1).validate()  # type: ignore[arg-type]
