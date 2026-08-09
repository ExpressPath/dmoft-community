from __future__ import annotations

import os
import tempfile
from collections.abc import Iterable
from contextlib import suppress
from pathlib import Path

from dmoft.container.models import ExpectedOutputBehavior, RecoveredObject
from dmoft.errors import ContainerError

_WINDOWS_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{index}" for index in range(1, 10)),
    *(f"LPT{index}" for index in range(1, 10)),
}


def store_recovered_object(
    recovered: RecoveredObject,
    destination_directory: Path,
    *,
    user_approved: bool,
    overwrite: bool = False,
    require_sender_authentication: bool = False,
    forbidden_paths: Iterable[Path] = (),
) -> Path:
    """Write authenticated plaintext through a same-directory temporary file."""

    if not user_approved:
        raise ContainerError("explicit user approval is required before final file output")
    if not recovered.receiver_authenticated:
        raise ContainerError("receiver authentication has not succeeded")
    if require_sender_authentication and not recovered.sender_authenticated:
        raise ContainerError("trusted sender authentication is required before output")
    if recovered.manifest.expected_output_behavior != ExpectedOutputBehavior.SAVE_FILE:
        raise ContainerError("manifest does not request file output")
    recovered.manifest.validate()
    if len(recovered.payload) != recovered.manifest.original_file_size:
        raise ContainerError("authenticated payload length disagrees with the manifest")

    base = Path(destination_directory).resolve(strict=True)
    if not base.is_dir():
        raise NotADirectoryError(f"output destination is not a directory: {base}")
    filename = _portable_filename(recovered.manifest.logical_file_name)
    final_path = (base / filename).resolve(strict=False)
    if final_path.parent != base:
        raise ContainerError("resolved output path escapes the selected directory")
    protected_paths = {Path(path).resolve(strict=False) for path in forbidden_paths}
    if final_path in protected_paths:
        raise ContainerError(f"refusing to replace protected internal path: {final_path}")
    if final_path.exists() and not overwrite:
        raise FileExistsError(f"output file already exists: {final_path}")

    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{filename}.", suffix=".tmp", dir=base)
    temporary_path = Path(temporary_name)
    placeholder_reserved = False
    try:
        with os.fdopen(descriptor, "wb") as temporary_file:
            temporary_file.write(recovered.payload)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())
        with suppress(OSError):
            os.chmod(temporary_path, 0o600)
        if not overwrite:
            reservation = os.open(final_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(reservation)
            placeholder_reserved = True
        os.replace(temporary_path, final_path)
        placeholder_reserved = False
        _fsync_directory_if_supported(base)
    except BaseException:
        temporary_path.unlink(missing_ok=True)
        if placeholder_reserved:
            final_path.unlink(missing_ok=True)
        raise
    return final_path


def _portable_filename(filename: str) -> str:
    if not filename or filename in (".", ".."):
        raise ContainerError("received filename is invalid")
    if "/" in filename or "\\" in filename or any(ord(character) < 32 for character in filename):
        raise ContainerError("received filename contains a path or control character")
    if filename.endswith((" ", ".")):
        raise ContainerError("received filename has a non-portable trailing character")
    stem = filename.split(".", 1)[0].upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        return f"_{filename}"
    return filename


def _fsync_directory_if_supported(directory: Path) -> None:
    if os.name == "nt":
        return
    descriptor = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
