import pytest

from dmoft.container import inspect_public_container
from dmoft.container.cbor import canonical_cbor_dumps
from dmoft.errors import ContainerError


def _container(*, session_id: bytes = bytes(range(16))) -> bytes:
    context = {
        0: "DMOFT-CONTEXT",
        1: 1,
        2: session_id,
        3: bytes(32),
        4: b"k" * 32,
        5: 1,
        6: 65536,
        7: 1,
        8: 100,
        9: 1,
    }
    return canonical_cbor_dumps(
        {
            0: "DMOFT-CONTAINER",
            1: 1,
            2: context,
            3: b"encapsulation",
            4: b"manifest",
            5: [b"chunk"],
            6: None,
            7: bytes(32),
            8: None,
        }
    )


def test_public_container_inspection_extracts_optical_session() -> None:
    information = inspect_public_container(_container())

    assert information.session_id == bytes(range(16))
    assert information.chunk_size == 65536
    assert information.padded_payload_size == 100


def test_public_container_inspection_is_strict_but_not_authentication() -> None:
    with pytest.raises(ContainerError):
        inspect_public_container(_container(session_id=b"short"))
