from pathlib import Path

import pytest

import dmoft.receiver.replay as replay_module
from dmoft.container.models import (
    ExpectedOutputBehavior,
    FileManifest,
    PermissionPolicy,
    RecoveredObject,
)
from dmoft.errors import ContainerError, ReplayError
from dmoft.protocol import CompressionId
from dmoft.receiver import PersistentReplayTokenSet, ReplayCache, store_recovered_object


def _recovered(filename: str = "context.bin") -> RecoveredObject:
    payload = b"authenticated data"
    import hashlib

    manifest = FileManifest(
        logical_file_name=filename,
        media_type="application/octet-stream",
        original_file_size=len(payload),
        compressed_payload_size=len(payload),
        padded_payload_size=len(payload),
        compression_algorithm=CompressionId.NONE,
        chunk_size=64 * 1024,
        chunk_count=1,
        plaintext_digest=hashlib.sha256(payload).digest(),
        application_profile="file",
        sender_identifier=None,
        creation_time=100,
        expiration_time=200,
        permission_policy=PermissionPolicy.USER_CONFIRMATION_REQUIRED,
        expected_output_behavior=ExpectedOutputBehavior.SAVE_FILE,
    )
    return RecoveredObject(payload, manifest, bytes(range(16)), True, False)


def test_safe_output_requires_approval_and_uses_final_name(tmp_path: Path) -> None:
    with pytest.raises(ContainerError, match="approval"):
        store_recovered_object(_recovered(), tmp_path, user_approved=False)

    output = store_recovered_object(_recovered(), tmp_path, user_approved=True)

    assert output == tmp_path / "context.bin"
    assert output.read_bytes() == b"authenticated data"
    assert not list(tmp_path.glob("*.tmp"))


def test_safe_output_refuses_overwrite_and_reserved_name(tmp_path: Path) -> None:
    (tmp_path / "context.bin").write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        store_recovered_object(_recovered(), tmp_path, user_approved=True)

    with pytest.raises(ContainerError, match="reserved"):
        store_recovered_object(_recovered("CON.txt"), tmp_path, user_approved=True)


@pytest.mark.parametrize("suffix", ["", "-wal", "-shm"])
def test_safe_output_never_replaces_replay_database_files(
    tmp_path: Path,
    suffix: str,
) -> None:
    cache = ReplayCache(tmp_path / ".dmoft-replay.sqlite3")
    protected_path = Path(f"{cache.database_path}{suffix}")
    if suffix and not protected_path.exists():
        protected_path.write_bytes(b"sqlite sidecar sentinel")
    original = protected_path.read_bytes()

    with pytest.raises(ContainerError, match="protected internal path"):
        store_recovered_object(
            _recovered(protected_path.name),
            tmp_path,
            user_approved=True,
            overwrite=True,
            forbidden_paths=cache.protected_paths,
        )

    assert protected_path.read_bytes() == original


def test_replay_cache_rejects_session_or_request_reuse(tmp_path: Path) -> None:
    cache = ReplayCache(tmp_path / "replay.sqlite3")
    session = bytes(range(16))
    nonce = bytes(range(32))
    cache.consume(session_id=session, request_nonce=nonce, expires_at=200, now=100)

    assert cache.is_consumed(session_id=session, now=101)
    assert cache.is_consumed(request_nonce=nonce, now=101)
    with pytest.raises(ReplayError):
        cache.consume(session_id=session, request_nonce=bytes(32), expires_at=200, now=101)
    with pytest.raises(ReplayError):
        cache.consume(session_id=bytes(16), request_nonce=nonce, expires_at=200, now=101)


def test_replay_cache_prunes_expired_entries(tmp_path: Path) -> None:
    cache = ReplayCache(tmp_path / "replay.sqlite3")
    cache.consume(
        session_id=b"a" * 16,
        request_nonce=b"a" * 32,
        expires_at=110,
        now=100,
    )

    cache.consume(
        session_id=b"b" * 16,
        request_nonce=b"b" * 32,
        expires_at=200,
        now=111,
    )

    assert not cache.is_consumed(session_id=b"a" * 16, now=111)


def test_replay_cache_fails_closed_when_all_entries_are_live(tmp_path: Path) -> None:
    cache = ReplayCache(tmp_path / "replay.sqlite3", maximum_entries=2)
    cache.consume(
        session_id=b"a" * 16,
        request_nonce=b"a" * 32,
        expires_at=200,
        now=100,
    )
    cache.consume(
        session_id=b"b" * 16,
        request_nonce=b"b" * 32,
        expires_at=200,
        now=100,
    )

    with pytest.raises(ReplayError, match="full of unexpired entries"):
        cache.consume(
            session_id=b"c" * 16,
            request_nonce=b"c" * 32,
            expires_at=200,
            now=101,
        )

    assert cache.is_consumed(session_id=b"a" * 16, now=101)
    assert cache.is_consumed(session_id=b"b" * 16, now=101)
    assert not cache.is_consumed(session_id=b"c" * 16, now=101)

    cache.consume(
        session_id=b"c" * 16,
        request_nonce=b"c" * 32,
        expires_at=300,
        now=201,
    )
    assert cache.is_consumed(session_id=b"c" * 16, now=201)


def test_default_replay_cache_creates_private_state_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    database_path = tmp_path / "private-state" / "replay.sqlite3"
    monkeypatch.setattr(
        replay_module,
        "default_replay_database_path",
        lambda: database_path,
    )

    cache = replay_module.create_default_replay_cache(maximum_entries=7)

    assert cache.database_path == database_path
    assert cache.maximum_entries == 7
    assert database_path.is_file()


def test_persistent_replay_token_set_consumes_all_bindings(tmp_path: Path) -> None:
    cache = ReplayCache(tmp_path / "replay.sqlite3")
    tokens = PersistentReplayTokenSet(
        cache,
        session_id=b"s" * 16,
        request_nonce=b"n" * 32,
        expires_at=200,
        now=100,
    )
    token = b"t" * 32

    assert token not in tokens
    tokens.add(token)

    assert token in tokens
    assert cache.is_consumed(session_id=b"s" * 16, now=101)
    assert cache.is_consumed(request_nonce=b"n" * 32, now=101)
