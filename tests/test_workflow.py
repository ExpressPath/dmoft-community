from dataclasses import replace
from pathlib import Path

import pytest

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: F401
except ImportError as error:
    pytest.skip(f"cryptography backend unavailable: {error}", allow_module_level=True)

from dmoft.crypto import ReceiverIdentity, create_receiver_request
from dmoft.errors import ContainerError
from dmoft.receiver import ReplayCache
from dmoft.workflow import (
    authenticate_and_store_container,
    create_secure_transfer,
    receive_camera_frames,
)


def test_secure_generation_camera_reading_and_approved_output(tmp_path: Path) -> None:
    receiver = ReceiverIdentity.generate()
    request = create_receiver_request(receiver, now=2_000_000_000, lifetime_seconds=600)
    payload = b"private optical workflow" * 100
    transfer = create_secure_transfer(
        payload,
        logical_file_name="context.bin",
        media_type="application/octet-stream",
        receiver_request=request,
        now=2_000_000_010,
    )
    images = [
        transfer.frames.next_packet().render(pixels_per_module=8)
        for _ in range(transfer.frames.initial_packet_count)
    ]

    result = receive_camera_frames(
        images,
        receiver_request=request,
        receiver_identity=receiver,
        replay_cache=ReplayCache(tmp_path / "replay.sqlite3"),
        destination_directory=tmp_path,
        user_approved=True,
        now=2_000_000_020,
    )

    assert result.output_path.read_bytes() == payload
    assert result.recovered.receiver_authenticated


@pytest.mark.parametrize(
    "request_change",
    [
        {"supported_geometry_profiles": (999,)},
        {"supported_color_profiles": (2,)},
    ],
)
def test_secure_generation_requires_implemented_optical_profile(
    tmp_path: Path,
    request_change: dict[str, tuple[int, ...]],
) -> None:
    receiver = ReceiverIdentity.generate()
    request = create_receiver_request(receiver, now=2_000_000_000)

    with pytest.raises(ContainerError, match="implemented C4-R"):
        create_secure_transfer(
            b"payload",
            logical_file_name="context.bin",
            media_type="application/octet-stream",
            receiver_request=replace(request, **request_change),
            now=2_000_000_001,
        )


@pytest.mark.parametrize("suffix", ["", "-wal", "-shm"])
def test_secure_workflow_never_overwrites_explicit_replay_state(
    tmp_path: Path,
    suffix: str,
) -> None:
    receiver = ReceiverIdentity.generate()
    request = create_receiver_request(receiver, now=2_000_000_000, lifetime_seconds=600)
    payload = b"malicious replay database replacement"
    transfer = create_secure_transfer(
        payload,
        logical_file_name=f"replay.sqlite3{suffix}",
        media_type="application/octet-stream",
        receiver_request=request,
        now=2_000_000_010,
    )
    destination = tmp_path / "received"
    destination.mkdir()
    cache = ReplayCache(destination / "replay.sqlite3")

    with pytest.raises(ContainerError, match="protected internal path"):
        authenticate_and_store_container(
            transfer.container.encoded_container,
            receiver_request=request,
            receiver_identity=receiver,
            replay_cache=cache,
            destination_directory=destination,
            user_approved=True,
            overwrite=True,
            now=2_000_000_020,
        )

    assert cache.database_path.read_bytes().startswith(b"SQLite format 3\x00")
    assert cache.is_consumed(session_id=transfer.container.session_id, now=2_000_000_020)
