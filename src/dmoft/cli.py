from __future__ import annotations

import argparse
import contextlib
import hashlib
import hmac
import json
import mimetypes
import os
import platform
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

import cbor2
import cryptography
import cv2
import numpy as np
import zstandard

from dmoft import __version__
from dmoft.adaptive import (
    default_optical_candidates,
    parse_adaptive_plan_json,
    plan_adaptive_profile,
)
from dmoft.benchmark import SyntheticChannel, run_synthetic_benchmark
from dmoft.container import inspect_public_container
from dmoft.errors import DmoftError, FountainDecodeError, FrameDecodeError
from dmoft.optical import JPEG, PNG, decode_static_frame, load_bounded_image, render_static_frame
from dmoft.optical.layout import DMOFT_C4_R1_STATIC_LAYOUT
from dmoft.protocol import (
    DEFAULT_RESOURCE_LIMITS,
    DMOFT_C4_R1,
    PROTOCOL_MAJOR,
    PROTOCOL_MINOR,
    ResourceLimits,
)
from dmoft.slh_dsa import (
    MAXIMUM_SLH_DSA_FAST_LANE_SIZE,
    SLH_DSA_PARAMETER_SET_BY_NAME,
    SlhDsaFastLaneReceiver,
    SlhDsaMessageDigestId,
    SlhDsaSignatureMode,
    SlhDsaSignatureObject,
    create_fast_lane_transfer,
    parameter_set_from_name,
    stream_fast_lane_object,
)
from dmoft.transfer import DynamicTransferGenerator, DynamicTransferSessionManager

if TYPE_CHECKING:
    from dmoft.crypto import ReceiverRequest

_MAXIMUM_PEM_BYTES = 64 * 1024
_MAXIMUM_PASSWORD_BYTES = 4 * 1024
_MAXIMUM_ADAPTIVE_PLAN_BYTES = 2 * 1024 * 1024
_MAXIMUM_CONTAINER_BYTES = (
    DEFAULT_RESOURCE_LIMITS.maximum_object_size
    + DEFAULT_RESOURCE_LIMITS.maximum_manifest_size
    + (1024 * 1024)
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dmoft",
        description="DMOFT reference implementation tools",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("doctor", help="verify runtime dependencies")
    profile = subparsers.add_parser("profile", help="show the initial MVP profile")
    profile.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    adaptive_plan = subparsers.add_parser(
        "adaptive-plan",
        help="evaluate measured PrismGlyph candidates without changing the wire profile",
    )
    adaptive_plan.add_argument("input", type=Path, help="bounded channel-measurement JSON")
    generate = subparsers.add_parser(
        "generate-lab",
        help="render an unencrypted Phase 1 static laboratory frame",
    )
    generate.add_argument("input", type=Path, help="input payload (maximum 10,080 bytes)")
    generate.add_argument("output", type=Path, help="output lossless PNG")
    generate.add_argument(
        "--pixels-per-module",
        type=int,
        default=8,
        help="render scale in pixels per logical module (default: 8)",
    )
    generate.add_argument("--overwrite", action="store_true", help="replace an existing PNG")
    read = subparsers.add_parser(
        "read-lab",
        help="read and validate a Phase 1 static laboratory frame",
    )
    read.add_argument("input", type=Path, help="camera image or generated PNG")
    read.add_argument("--output", type=Path, help="optional recovered laboratory payload")
    read.add_argument(
        "--allow-unauthenticated-output",
        action="store_true",
        help="explicitly permit writing CRC-checked but cryptographically unauthenticated bytes",
    )
    read.add_argument("--overwrite", action="store_true", help="replace an existing output file")
    read.add_argument("--json", action="store_true", help="emit machine-readable diagnostics")
    generate_stream = subparsers.add_parser(
        "generate-stream",
        help="render a protected static/hybrid stream from an encrypted DMOFT container",
    )
    generate_stream.add_argument("input", type=Path, help="authenticated-encryption container")
    generate_stream.add_argument("output_directory", type=Path, help="existing frame directory")
    generate_stream.add_argument(
        "--frames",
        type=int,
        help="number of PNG frames (default: systematic plus 20%% initial repairs)",
    )
    generate_stream.add_argument(
        "--pixels-per-module",
        type=int,
        default=8,
        help="render scale in pixels per logical module (default: 8)",
    )
    generate_stream.add_argument("--overwrite", action="store_true", help="replace frame files")
    read_stream = subparsers.add_parser(
        "read-stream",
        help="reconstruct an encrypted DMOFT container from protected PNG frames",
    )
    read_stream.add_argument(
        "inputs",
        type=Path,
        nargs="+",
        help="PNG files or directories containing frame-*.png",
    )
    read_stream.add_argument("--output", type=Path, required=True, help="reconstructed container")
    read_stream.add_argument("--overwrite", action="store_true", help="replace the container")
    read_stream.add_argument("--json", action="store_true", help="emit machine-readable metrics")
    benchmark = subparsers.add_parser(
        "benchmark-transport",
        help="run a synthetic optical benchmark with a sender-side byte-equality oracle",
    )
    benchmark.add_argument("input", type=Path, help="encrypted DMOFT container")
    benchmark.add_argument("--noise", type=float, default=0.0, help="Gaussian noise sigma")
    benchmark.add_argument("--blur", type=float, default=0.0, help="Gaussian blur sigma")
    benchmark.add_argument("--brightness", type=float, default=1.0, help="brightness multiplier")
    benchmark.add_argument("--downscale", type=float, default=1.0, help="capture scale")
    benchmark.add_argument("--drop-every", type=int, help="drop each nth frame")
    benchmark.add_argument("--maximum-frames", type=int, default=1000)
    benchmark.add_argument("--pixels-per-module", type=int, default=8)
    request = subparsers.add_parser(
        "request-create",
        help="create a receiver identity and receiver-request QR",
    )
    request.add_argument("identity", type=Path, help="output X25519 private-key PEM")
    request.add_argument("request", type=Path, help="output canonical receiver-request CBOR")
    request.add_argument("qr", type=Path, help="output monochrome request PNG")
    request.add_argument("--password-file", type=Path, help="file containing PEM password")
    request.add_argument(
        "--unencrypted-private-key",
        action="store_true",
        help="explicitly allow an unencrypted identity PEM",
    )
    request.add_argument("--lifetime", type=int, default=300, help="request lifetime in seconds")
    request.add_argument("--maximum-object-size", type=int, default=64 * 1024 * 1024)
    request.add_argument("--overwrite", action="store_true")
    secure_pack = subparsers.add_parser(
        "secure-pack",
        help="compress and encrypt a file for one receiver request",
    )
    secure_pack.add_argument("input", type=Path)
    secure_pack.add_argument("request", type=Path, help="receiver-request CBOR or QR PNG")
    secure_pack.add_argument("output", type=Path, help="encrypted DMOFT container")
    secure_pack.add_argument("--media-type", help="manifest media type")
    secure_pack.add_argument("--application-profile", default="file")
    secure_pack.add_argument("--chunk-size", type=int, default=64 * 1024)
    secure_pack.add_argument("--high-confidentiality-padding", action="store_true")
    secure_pack.add_argument("--sender-identity", type=Path, help="optional Ed25519 PEM")
    secure_pack.add_argument("--sender-password-file", type=Path)
    secure_pack.add_argument("--overwrite", action="store_true")
    secure_open = subparsers.add_parser(
        "secure-open",
        help="authenticate, decrypt, and explicitly save a reconstructed container",
    )
    secure_open.add_argument("input", type=Path, help="reconstructed encrypted container")
    secure_open.add_argument("request", type=Path, help="retained receiver-request CBOR")
    secure_open.add_argument("identity", type=Path, help="retained X25519 private-key PEM")
    secure_open.add_argument("destination", type=Path, help="existing final output directory")
    secure_open.add_argument("--password-file", type=Path)
    secure_open.add_argument(
        "--replay-database",
        type=Path,
        help="persistent cache path (default: private per-user state directory)",
    )
    secure_open.add_argument("--trusted-sender", type=Path, action="append", default=[])
    secure_open.add_argument("--require-sender-authentication", action="store_true")
    secure_open.add_argument(
        "--approve-save",
        action="store_true",
        help="explicitly approve authenticated plaintext output",
    )
    secure_open.add_argument("--overwrite", action="store_true")
    slh_pack = subparsers.add_parser(
        "slh-pack",
        help="build a compact FIPS 205 signature transport object",
    )
    slh_pack.add_argument("signature", type=Path, help="raw external SLH-DSA signature")
    slh_pack.add_argument("message", type=Path, help="exact message that was signed")
    slh_pack.add_argument("output", type=Path, help="output deterministic CBOR object")
    slh_pack.add_argument(
        "--parameter-set",
        required=True,
        choices=tuple(SLH_DSA_PARAMETER_SET_BY_NAME),
    )
    slh_pack.add_argument("--mode", choices=("pure", "prehash"), default="pure")
    slh_pack.add_argument(
        "--digest",
        choices=("auto", "sha256", "sha512", "shake128", "shake256"),
        default="auto",
        help="message binding digest; also FIPS 205 PH in prehash mode",
    )
    slh_pack.add_argument(
        "--context-hex",
        default="",
        help="application context as hex; the session-binding prefix is added automatically",
    )
    public_key = slh_pack.add_mutually_exclusive_group(required=True)
    public_key.add_argument(
        "--public-key",
        type=Path,
        help="untrusted raw FIPS 205 public-key hint to embed in the transport object",
    )
    public_key.add_argument(
        "--public-key-id",
        help="32-byte domain-separated public-key identifier in hexadecimal",
    )
    slh_pack.add_argument(
        "--session-id",
        required=True,
        help="pre-established one-time 16-byte session ID in hexadecimal",
    )
    slh_pack.add_argument("--overwrite", action="store_true")
    slh_inspect = subparsers.add_parser(
        "slh-inspect",
        help="strictly inspect a compact FIPS 205 signature object",
    )
    slh_inspect.add_argument("input", type=Path)
    slh_inspect.add_argument("--json", action="store_true")
    slh_generate = subparsers.add_parser(
        "slh-generate-stream",
        help="render a systematic FIPS 205 signature optical stream",
    )
    slh_generate.add_argument("input", type=Path, help="validated signature CBOR object")
    slh_generate.add_argument("output_directory", type=Path)
    slh_generate.add_argument("--frames", type=int)
    slh_generate.add_argument("--pixels-per-module", type=int, default=8)
    slh_generate.add_argument("--overwrite", action="store_true")
    slh_read = subparsers.add_parser(
        "slh-read-stream",
        help="reconstruct and structurally validate a signature from PNG frames",
    )
    slh_read.add_argument("inputs", type=Path, nargs="+")
    slh_read.add_argument("--output", type=Path, required=True)
    slh_read.add_argument("--overwrite", action="store_true")
    slh_read.add_argument("--json", action="store_true")
    return parser


def doctor() -> int:
    versions = {
        "dmoft": __version__,
        "python": platform.python_version(),
        "opencv": cv2.__version__,
        "numpy": np.__version__,
        "cryptography": cryptography.__version__,
        "cbor2": _package_version(cbor2),
        "zstandard": zstandard.__version__,
    }
    crypto_available, crypto_detail = _probe_crypto_backend()
    status = "OK" if crypto_available else "OPTICAL-ONLY"
    print(f"DMOFT development environment: {status}")
    for name, version in versions.items():
        print(f"  {name}: {version}")
    print(f"  secure crypto backend: {crypto_detail}")
    return 0 if crypto_available else 2


def show_profile(*, as_json: bool) -> int:
    profile = DMOFT_C4_R1.to_dict()
    profile["wire_protocol_version"] = f"{PROTOCOL_MAJOR}.{PROTOCOL_MINOR}"
    if as_json:
        print(json.dumps(profile, indent=2))
    else:
        print(
            f"{profile['name']} (profile {profile['profile_version']}; "
            f"wire protocol {profile['wire_protocol_version']})"
        )
        print(f"  color profile: {profile['colors']['profile_id']}")
        print(f"  bits/cell: {DMOFT_C4_R1.colors.bits_per_cell}")
        print(f"  core ratio: {profile['geometry']['colored_core_ratio']:.2f}")
        print(f"  frame rate: {profile['frame_rate']} FPS")
    return 0


def adaptive_plan(input_path: Path) -> int:
    plan_input = parse_adaptive_plan_json(
        _read_bounded_file(
            input_path,
            _MAXIMUM_ADAPTIVE_PLAN_BYTES,
            "adaptive plan input",
        )
    )
    decision = plan_adaptive_profile(
        plan_input.payload,
        default_optical_candidates(),
        plan_input.measurements,
        constraints=plan_input.constraints,
        activation_evidence=plan_input.activation_evidence,
    )
    print(json.dumps(decision.to_dict(), indent=2, sort_keys=True))
    return 0 if decision.selected_candidate_id is not None else 3


def generate_lab_frame(
    input_path: Path,
    output_path: Path,
    *,
    pixels_per_module: int,
    overwrite: bool,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> int:
    if output_path.suffix.lower() != ".png":
        raise ValueError("laboratory frames must be written as lossless .png files")
    payload = _read_bounded_file(
        input_path,
        DMOFT_C4_R1_STATIC_LAYOUT.payload_capacity_bytes,
        "laboratory payload",
    )
    image = render_static_frame(
        payload,
        pixels_per_module=pixels_per_module,
        limits=limits,
    )
    encoded, png = cv2.imencode(".png", image)
    if not encoded:
        raise OSError("OpenCV could not encode the frame as PNG")
    _atomic_write(output_path, png.tobytes(), overwrite=overwrite)
    print(
        "WARNING: Phase 1 laboratory frames are unencrypted and provide no sender or "
        "receiver authentication.",
        file=sys.stderr,
    )
    print(
        f"Generated {output_path} ({len(payload)} / "
        f"{DMOFT_C4_R1_STATIC_LAYOUT.payload_capacity_bytes} payload bytes)"
    )
    return 0


def read_lab_frame(
    input_path: Path,
    *,
    output_path: Path | None,
    allow_unauthenticated_output: bool,
    overwrite: bool,
    as_json: bool,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> int:
    image = load_bounded_image(
        input_path,
        allowed_formats=(PNG, JPEG),
        limits=limits,
        name="laboratory frame image",
    )
    decoded = decode_static_frame(image, limits=limits)
    if output_path is not None:
        if not allow_unauthenticated_output:
            raise ValueError(
                "refusing to write unauthenticated bytes; pass "
                "--allow-unauthenticated-output for Phase 1 laboratory testing"
            )
        _atomic_write(output_path, decoded.payload, overwrite=overwrite)
        print(
            "WARNING: Output passed CRC32 only; it is not cryptographically authenticated.",
            file=sys.stderr,
        )

    result = {
        "payload_length": len(decoded.payload),
        "payload_crc32": f"{decoded.header.payload_crc32:08x}",
        "payload_sha256": hashlib.sha256(decoded.payload).hexdigest(),
        "rotation_quarter_turns_ccw": decoded.statistics.rotation_quarter_turns_ccw,
        "finder_score": decoded.statistics.finder_score,
        "mean_symbol_confidence": decoded.statistics.mean_symbol_confidence,
        "minimum_symbol_confidence": decoded.statistics.minimum_symbol_confidence,
        "erasure_count": decoded.statistics.erasure_count,
        "output_written": str(output_path) if output_path is not None else None,
        "cryptographically_authenticated": False,
    }
    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Decoded {result['payload_length']} bytes; CRC32 {result['payload_crc32']}")
        print(f"  SHA-256: {result['payload_sha256']}")
        print(f"  finder score: {result['finder_score']:.3f}")
        print(f"  erasures: {result['erasure_count']}")
        print("  cryptographically authenticated: no (Phase 1 laboratory frame)")
    return 0


def generate_stream_frames(
    input_path: Path,
    output_directory: Path,
    *,
    frame_count: int | None,
    pixels_per_module: int,
    overwrite: bool,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> int:
    encoded_container = _read_bounded_file(
        input_path,
        _MAXIMUM_CONTAINER_BYTES,
        "encrypted container",
    )
    public_information = inspect_public_container(encoded_container)
    generator = DynamicTransferGenerator(
        encoded_container,
        session_id=public_information.session_id,
        limits=limits,
    )
    count = generator.initial_packet_count if frame_count is None else frame_count
    if not 1 <= count <= 100_000:
        raise ValueError("frame count must be in 1..100000")
    directory = output_directory.resolve(strict=True)
    if not directory.is_dir():
        raise NotADirectoryError(f"frame output is not a directory: {directory}")
    frame_paths = [directory / f"frame-{index:06d}.png" for index in range(count)]
    manifest_path = directory / "stream-manifest.json"
    if not overwrite:
        existing = [path for path in [*frame_paths, manifest_path] if path.exists()]
        if existing:
            raise FileExistsError(f"stream output already exists: {existing[0]}")

    frame_types: dict[str, int] = {}
    for path in frame_paths:
        packet = generator.next_packet()
        image = packet.render(pixels_per_module=pixels_per_module, limits=limits)
        encoded, png = cv2.imencode(".png", image)
        if not encoded:
            raise OSError("OpenCV could not encode a transport frame as PNG")
        _atomic_write(path, png.tobytes(), overwrite=overwrite)
        name = packet.header.frame_type.name.lower()
        frame_types[name] = frame_types.get(name, 0) + 1
    manifest = {
        "protocol": "DMOFT 0.2",
        "session_id": public_information.session_id.hex(),
        "encrypted_container_bytes": len(encoded_container),
        "frame_count": count,
        "frame_types": frame_types,
        "symbols_per_frame": generator.symbols_per_frame,
        "transfer_mode": generator.transfer_mode.name,
        "cryptographically_authenticated_by_this_command": False,
    }
    _atomic_write(
        manifest_path,
        (json.dumps(manifest, indent=2) + "\n").encode(),
        overwrite=overwrite,
    )
    print(f"Generated {count} protected optical frames in {directory}")
    return 0


def read_stream_frames(
    inputs: list[Path],
    output_path: Path,
    *,
    overwrite: bool,
    as_json: bool,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> int:
    image_paths = _expand_image_inputs(inputs)
    receiver = DynamicTransferSessionManager(limits=limits)
    accepted = rejected = 0
    for path in image_paths:
        try:
            image = load_bounded_image(
                path,
                allowed_formats=(PNG,),
                limits=limits,
                name="transport frame image",
            )
            receiver.process_image(image)
        except (FrameDecodeError, FountainDecodeError, ValueError):
            rejected += 1
            continue
        accepted += 1
        if receiver.can_recover_object:
            break
    if not receiver.can_recover_object:
        raise FountainDecodeError(
            f"stream is incomplete after {accepted} accepted and {rejected} rejected frames"
        )
    encoded_container = receiver.reconstruct()
    public_information = inspect_public_container(encoded_container)
    if public_information.session_id != receiver.session_id:
        raise FountainDecodeError("optical and container session identifiers disagree")
    _atomic_write(output_path, encoded_container, overwrite=overwrite)
    result = {
        "encrypted_container_bytes": len(encoded_container),
        "accepted_frames": accepted,
        "rejected_frames": rejected,
        "independent_symbols": receiver.accepted_symbol_count,
        "session_id": public_information.session_id.hex(),
        "output": str(output_path),
        "cryptographically_authenticated": False,
        "next_required_step": "open and authenticate the encrypted container",
    }
    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(
            f"Reconstructed {len(encoded_container)} encrypted bytes from "
            f"{accepted} accepted frames"
        )
        print("Cryptographic authentication has not yet been performed.")
    return 0


def benchmark_transport(
    input_path: Path,
    *,
    noise: float,
    blur: float,
    brightness: float,
    downscale: float,
    drop_every: int | None,
    maximum_frames: int,
    pixels_per_module: int,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> int:
    encoded_container = _read_bounded_file(
        input_path,
        _MAXIMUM_CONTAINER_BYTES,
        "encrypted container",
    )
    information = inspect_public_container(encoded_container)
    expected_digest = hashlib.sha256(encoded_container).digest()
    channel = SyntheticChannel(
        name="cli-synthetic",
        brightness_gain=brightness,
        gaussian_noise_sigma=noise,
        blur_sigma=blur,
        downscale=downscale,
        drop_every_nth_frame=drop_every,
    )
    result = run_synthetic_benchmark(
        encoded_container,
        session_id=information.session_id,
        authenticator=lambda recovered: hmac.compare_digest(
            hashlib.sha256(recovered).digest(), expected_digest
        ),
        channel=channel,
        pixels_per_module=pixels_per_module,
        maximum_frames=maximum_frames,
        limits=limits,
    )
    report = result.to_dict()
    report["authentication_basis"] = "sender-known byte equality; laboratory oracle only"
    print(json.dumps(report, indent=2))
    print(
        "WARNING: This benchmark uses a sender-side equality oracle, not receiver-bound "
        "container authentication.",
        file=sys.stderr,
    )
    return 0


def create_request_files(
    identity_path: Path,
    request_path: Path,
    qr_path: Path,
    *,
    password_file: Path | None,
    unencrypted_private_key: bool,
    lifetime: int,
    maximum_object_size: int,
    overwrite: bool,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> int:
    from dmoft.crypto import (
        ReceiverIdentity,
        create_receiver_request,
        render_receiver_request_qr,
        serialize_receiver_identity,
    )

    if password_file is not None and unencrypted_private_key:
        raise ValueError("choose either --password-file or --unencrypted-private-key")
    if password_file is None and not unencrypted_private_key:
        raise ValueError("a password file is required unless unencrypted storage is explicit")
    outputs = (identity_path, request_path, qr_path)
    for output in outputs:
        if not output.parent.resolve().is_dir():
            raise FileNotFoundError(f"request output directory does not exist: {output.parent}")
    if not overwrite:
        existing = next((path for path in outputs if path.exists()), None)
        if existing is not None:
            raise FileExistsError(f"request output already exists: {existing}")
    if qr_path.suffix.lower() != ".png":
        raise ValueError("receiver request QR must use a lossless .png extension")
    password = _read_password(password_file)
    identity = ReceiverIdentity.generate()
    request = create_receiver_request(
        identity,
        lifetime_seconds=lifetime,
        maximum_object_size=maximum_object_size,
        limits=limits,
    )
    qr = render_receiver_request_qr(request, limits=limits)
    encoded, png = cv2.imencode(".png", qr)
    if not encoded:
        raise OSError("OpenCV could not encode the receiver request QR")
    _atomic_write(
        identity_path,
        serialize_receiver_identity(identity, password=password),
        overwrite=overwrite,
    )
    with contextlib.suppress(OSError):
        os.chmod(identity_path, 0o600)
    _atomic_write(request_path, request.to_cbor(), overwrite=overwrite)
    _atomic_write(qr_path, png.tobytes(), overwrite=overwrite)
    if password is None:
        print("WARNING: Receiver private key was stored without PEM encryption.", file=sys.stderr)
    print(f"Created receiver request expiring at {request.expiration_time}")
    return 0


def secure_pack_file(
    input_path: Path,
    request_path: Path,
    output_path: Path,
    *,
    media_type: str | None,
    application_profile: str,
    chunk_size: int,
    high_confidentiality_padding: bool,
    sender_identity_path: Path | None,
    sender_password_file: Path | None,
    overwrite: bool,
) -> int:
    from dmoft.container.secure import build_encrypted_container
    from dmoft.crypto import load_sender_identity, require_c4_r1_support

    request = _load_receiver_request(request_path)
    require_c4_r1_support(request)
    sender_identity = None
    if sender_identity_path is not None:
        sender_identity = load_sender_identity(
            _read_bounded_file(sender_identity_path, _MAXIMUM_PEM_BYTES, "sender identity PEM"),
            password=_read_password(sender_password_file),
        )
    elif sender_password_file is not None:
        raise ValueError("--sender-password-file requires --sender-identity")
    detected_media_type = media_type or mimetypes.guess_type(input_path.name)[0]
    built = build_encrypted_container(
        _read_bounded_file(
            input_path,
            request.maximum_object_size,
            "sender plaintext",
        ),
        logical_file_name=input_path.name,
        media_type=detected_media_type or "application/octet-stream",
        receiver_request=request,
        application_profile=application_profile,
        chunk_size=chunk_size,
        high_confidentiality_padding=high_confidentiality_padding,
        sender_identity=sender_identity,
    )
    _atomic_write(output_path, built.encoded_container, overwrite=overwrite)
    print(
        f"Created receiver-bound container {output_path} "
        f"({len(built.encoded_container)} bytes; session {built.session_id.hex()})"
    )
    return 0


def secure_open_file(
    input_path: Path,
    request_path: Path,
    identity_path: Path,
    destination: Path,
    *,
    password_file: Path | None,
    replay_database: Path | None,
    trusted_sender_paths: list[Path],
    require_sender_authentication: bool,
    approve_save: bool,
    overwrite: bool,
) -> int:
    from dmoft.crypto import load_receiver_identity, load_sender_public_key
    from dmoft.receiver import ReplayCache, create_default_replay_cache
    from dmoft.workflow import authenticate_and_store_container

    if not approve_save:
        raise ValueError("refusing plaintext output without --approve-save")
    request = _load_receiver_request(request_path)
    identity = load_receiver_identity(
        _read_bounded_file(identity_path, _MAXIMUM_PEM_BYTES, "receiver identity PEM"),
        password=_read_password(password_file),
    )
    trusted_senders = dict(
        load_sender_public_key(
            _read_bounded_file(path, _MAXIMUM_PEM_BYTES, "trusted sender public-key PEM")
        )
        for path in trusted_sender_paths
    )
    destination = destination.resolve(strict=True)
    replay_cache = (
        ReplayCache(replay_database)
        if replay_database is not None
        else create_default_replay_cache()
    )
    recovered, output_path = authenticate_and_store_container(
        _read_bounded_file(
            input_path,
            _MAXIMUM_CONTAINER_BYTES,
            "encrypted container",
        ),
        receiver_request=request,
        receiver_identity=identity,
        replay_cache=replay_cache,
        destination_directory=destination,
        user_approved=True,
        trusted_senders=trusted_senders,
        require_sender_authentication=require_sender_authentication,
        overwrite=overwrite,
    )
    print(f"Authenticated and saved {len(recovered.payload)} bytes to {output_path}")
    print(f"  receiver authenticated: {recovered.receiver_authenticated}")
    print(f"  trusted sender authenticated: {recovered.sender_authenticated}")
    return 0


def pack_slh_dsa_object(
    signature_path: Path,
    message_path: Path,
    output_path: Path,
    *,
    parameter_set_name: str,
    mode_name: str,
    digest_name: str,
    context_hex: str,
    public_key_path: Path | None,
    public_key_id_hex: str | None,
    session_id_hex: str,
    overwrite: bool,
) -> int:
    profile = parameter_set_from_name(parameter_set_name)
    mode = {
        "pure": SlhDsaSignatureMode.PURE,
        "prehash": SlhDsaSignatureMode.PREHASH,
    }[mode_name]
    digest_algorithm = _slh_digest_algorithm(digest_name, profile.security_category)
    public_key = (
        _read_bounded_file(
            public_key_path,
            profile.public_key_size,
            "SLH-DSA public-key input",
        )
        if public_key_path is not None
        else None
    )
    public_key_identifier = (
        _decode_exact_hex(public_key_id_hex, 32, "public-key identifier")
        if public_key_id_hex is not None
        else None
    )
    session_id = _decode_exact_hex(session_id_hex, 16, "session ID")
    try:
        context = bytes.fromhex(context_hex)
    except ValueError as error:
        raise ValueError("context must be hexadecimal bytes") from error
    transfer = create_fast_lane_transfer(
        parameter_set=profile.parameter_id,
        session_id=session_id,
        mode=mode,
        application_context=context,
        message=_read_bounded_file(
            message_path,
            DEFAULT_RESOURCE_LIMITS.maximum_object_size,
            "SLH-DSA message input",
        ),
        message_digest_algorithm=digest_algorithm,
        signature=_read_bounded_file(
            signature_path,
            profile.signature_size,
            "SLH-DSA signature input",
        ),
        public_key=public_key,
        public_key_identifier=public_key_identifier,
    )
    _atomic_write(output_path, transfer.encoded_object, overwrite=overwrite)
    print(
        f"Created {profile.standard_name} fast-lane object {output_path} "
        f"({len(transfer.encoded_object)} bytes; "
        f"session {transfer.signature_object.session_id.hex()})"
    )
    print(
        "Signature dimensions were validated; cryptographic verification was not performed.",
        file=sys.stderr,
    )
    return 0


def inspect_slh_dsa_object(input_path: Path, *, as_json: bool) -> int:
    signature_object = SlhDsaSignatureObject.from_cbor(
        _read_bounded_file(
            input_path,
            MAXIMUM_SLH_DSA_FAST_LANE_SIZE,
            "SLH-DSA fast-lane object",
        )
    )
    report = _slh_signature_report(signature_object)
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"{report['parameter_set']} {report['signature_bytes']} byte signature")
        print(f"  session: {report['session_id']}")
        print(f"  mode: {report['mode']}")
        print("  structural validation: yes")
        print("  cryptographic verification: no (external provider required)")
    return 0


def generate_slh_dsa_stream_frames(
    input_path: Path,
    output_directory: Path,
    *,
    frame_count: int | None,
    pixels_per_module: int,
    overwrite: bool,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> int:
    signature_object = SlhDsaSignatureObject.from_cbor(
        _read_bounded_file(
            input_path,
            MAXIMUM_SLH_DSA_FAST_LANE_SIZE,
            "SLH-DSA fast-lane object",
        )
    )
    transfer = stream_fast_lane_object(signature_object, limits=limits)
    count = transfer.frames.initial_packet_count if frame_count is None else frame_count
    if not 1 <= count <= 100_000:
        raise ValueError("frame count must be in 1..100000")
    directory = output_directory.resolve(strict=True)
    if not directory.is_dir():
        raise NotADirectoryError(f"frame output is not a directory: {directory}")
    frame_paths = [directory / f"frame-{index:06d}.png" for index in range(count)]
    manifest_path = directory / "stream-manifest.json"
    if not overwrite:
        existing = next(
            (path for path in [*frame_paths, manifest_path] if path.exists()),
            None,
        )
        if existing is not None:
            raise FileExistsError(f"stream output already exists: {existing}")

    frame_types: dict[str, int] = {}
    for path in frame_paths:
        packet = transfer.frames.next_packet()
        encoded, png = cv2.imencode(
            ".png",
            packet.render(pixels_per_module=pixels_per_module, limits=limits),
        )
        if not encoded:
            raise OSError("OpenCV could not encode a transport frame as PNG")
        _atomic_write(path, png.tobytes(), overwrite=overwrite)
        frame_type = packet.header.frame_type.name.lower()
        frame_types[frame_type] = frame_types.get(frame_type, 0) + 1
    manifest = {
        "profile": "DMOFT-SLHDSA-FAST-v1",
        "parameter_set": signature_object.profile.standard_name,
        "session_id": signature_object.session_id.hex(),
        "object_bytes": len(transfer.encoded_object),
        "frame_count": count,
        "frame_types": frame_types,
        "symbols_per_frame": transfer.frames.symbols_per_frame,
        "transfer_mode": transfer.frames.transfer_mode.name,
        "structurally_validated": True,
        "cryptographically_verified": False,
    }
    _atomic_write(
        manifest_path,
        (json.dumps(manifest, indent=2) + "\n").encode(),
        overwrite=overwrite,
    )
    print(f"Generated {count} SLH-DSA optical frames in {directory}")
    return 0


def read_slh_dsa_stream_frames(
    inputs: list[Path],
    output_path: Path,
    *,
    overwrite: bool,
    as_json: bool,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> int:
    receiver = SlhDsaFastLaneReceiver(limits=limits)
    accepted = rejected = 0
    for path in _expand_image_inputs(inputs):
        try:
            image = load_bounded_image(
                path,
                allowed_formats=(PNG,),
                limits=limits,
                name="SLH-DSA transport frame image",
            )
            receiver.process_image(image)
        except (FrameDecodeError, FountainDecodeError, ValueError):
            rejected += 1
            continue
        accepted += 1
        if receiver.can_recover_object:
            break
    if not receiver.can_recover_object:
        raise FountainDecodeError(
            f"SLH-DSA stream is incomplete after {accepted} accepted and {rejected} rejected frames"
        )
    signature_object = receiver.reconstruct()
    _atomic_write(output_path, signature_object.to_cbor(), overwrite=overwrite)
    report = _slh_signature_report(signature_object)
    report.update(
        {
            "accepted_frames": accepted,
            "rejected_frames": rejected,
            "independent_symbols": receiver.accepted_symbol_count,
            "output": str(output_path),
        }
    )
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"Reconstructed structurally valid {report['parameter_set']} signature "
            f"from {accepted} frames"
        )
        print("Cryptographic verification requires an external FIPS 205 provider.")
    return 0


def _slh_signature_report(signature_object: SlhDsaSignatureObject) -> dict[str, object]:
    return {
        "profile": "DMOFT-SLHDSA-FAST-v1",
        "parameter_set": signature_object.profile.standard_name,
        "parameter_set_id": int(signature_object.parameter_set),
        "security_category": signature_object.profile.security_category,
        "session_id": signature_object.session_id.hex(),
        "mode": signature_object.mode.name.lower(),
        "bound_context_bytes": len(signature_object.context),
        "application_context_bytes": len(signature_object.application_context),
        "message_digest_algorithm": signature_object.message_digest_algorithm.name.lower(),
        "message_digest": signature_object.message_digest.hex(),
        "public_key_identifier": signature_object.public_key_identifier.hex(),
        "public_key_included": signature_object.public_key is not None,
        "signature_bytes": len(signature_object.signature),
        "signature_sha256": hashlib.sha256(signature_object.signature).hexdigest(),
        "structurally_validated": True,
        "cryptographically_verified": False,
        "replay_checked": False,
        "verification_requirement": (
            "receiver-retained session, persistent replay check, trusted public key, "
            "exact message, and vetted external FIPS 205 provider"
        ),
    }


def _slh_digest_algorithm(name: str, security_category: int) -> SlhDsaMessageDigestId:
    if name == "auto":
        return (
            SlhDsaMessageDigestId.SHA256 if security_category == 1 else SlhDsaMessageDigestId.SHA512
        )
    return {
        "sha256": SlhDsaMessageDigestId.SHA256,
        "sha512": SlhDsaMessageDigestId.SHA512,
        "shake128": SlhDsaMessageDigestId.SHAKE128_256,
        "shake256": SlhDsaMessageDigestId.SHAKE256_512,
    }[name]


def _decode_exact_hex(value: str, size: int, name: str) -> bytes:
    try:
        decoded = bytes.fromhex(value)
    except ValueError as error:
        raise ValueError(f"{name} must be hexadecimal bytes") from error
    if len(decoded) != size:
        raise ValueError(f"{name} must be exactly {size} bytes")
    return decoded


def _read_bounded_file(path: Path, maximum_size: int, name: str) -> bytes:
    """Read at most ``maximum_size + 1`` bytes and reject overflow."""

    if type(maximum_size) is not int or maximum_size <= 0:
        raise ValueError("bounded file size must be a positive integer")
    with path.open("rb") as input_file:
        data = input_file.read(maximum_size + 1)
    if len(data) > maximum_size:
        raise ValueError(f"{name} exceeds {maximum_size} bytes")
    return data


def _load_receiver_request(
    path: Path,
    *,
    now: int | None = None,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
) -> ReceiverRequest:
    from dmoft.crypto import ReceiverRequest, decode_receiver_request_qr
    from dmoft.crypto.request import MAXIMUM_REQUEST_BYTES

    if path.suffix.lower() == ".png":
        image = load_bounded_image(
            path,
            allowed_formats=(PNG,),
            limits=limits,
            name="receiver-request QR image",
        )
        return decode_receiver_request_qr(image, now=now, limits=limits)
    return ReceiverRequest.from_cbor(
        _read_bounded_file(path, MAXIMUM_REQUEST_BYTES, "receiver-request CBOR"),
        now=now,
        limits=limits,
    )


def _read_password(path: Path | None) -> bytes | None:
    if path is None:
        return None
    password = _read_bounded_file(path, _MAXIMUM_PASSWORD_BYTES, "password file").rstrip(b"\r\n")
    if not password:
        raise ValueError("password file is empty")
    if b"\x00" in password:
        raise ValueError("password file must not contain NUL bytes")
    return password


def _probe_crypto_backend() -> tuple[bool, str]:
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        X25519PrivateKey.generate()
    except (ImportError, OSError) as error:
        return False, f"unavailable ({error})"
    return True, "OK"


def _expand_image_inputs(inputs: list[Path]) -> list[Path]:
    paths: list[Path] = []
    for candidate in inputs:
        if candidate.is_dir():
            paths.extend(sorted(candidate.glob("frame-*.png")))
        elif candidate.is_file():
            paths.append(candidate)
        else:
            raise FileNotFoundError(f"frame input does not exist: {candidate}")
    if not paths:
        raise ValueError("no protected PNG frames were found")
    if len(paths) > 100_000:
        raise ValueError("frame input count exceeds 100000")
    return paths


def _atomic_write(path: Path, data: bytes, *, overwrite: bool) -> None:
    parent = path.parent.resolve()
    if not parent.is_dir():
        raise FileNotFoundError(f"output directory does not exist: {parent}")
    if path.exists() and not overwrite:
        raise FileExistsError(f"output already exists: {path}")

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=parent
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as temporary_file:
            temporary_file.write(data)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())
        os.replace(temporary_path, path)
    except BaseException:
        temporary_path.unlink(missing_ok=True)
        raise


def _package_version(module: object) -> str:
    version = getattr(module, "__version__", None)
    return str(version) if version is not None else "installed"


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "doctor":
            return doctor()
        if args.command == "profile":
            return show_profile(as_json=args.json)
        if args.command == "adaptive-plan":
            return adaptive_plan(args.input)
        if args.command == "generate-lab":
            return generate_lab_frame(
                args.input,
                args.output,
                pixels_per_module=args.pixels_per_module,
                overwrite=args.overwrite,
            )
        if args.command == "read-lab":
            return read_lab_frame(
                args.input,
                output_path=args.output,
                allow_unauthenticated_output=args.allow_unauthenticated_output,
                overwrite=args.overwrite,
                as_json=args.json,
            )
        if args.command == "generate-stream":
            return generate_stream_frames(
                args.input,
                args.output_directory,
                frame_count=args.frames,
                pixels_per_module=args.pixels_per_module,
                overwrite=args.overwrite,
            )
        if args.command == "read-stream":
            return read_stream_frames(
                args.inputs,
                args.output,
                overwrite=args.overwrite,
                as_json=args.json,
            )
        if args.command == "benchmark-transport":
            return benchmark_transport(
                args.input,
                noise=args.noise,
                blur=args.blur,
                brightness=args.brightness,
                downscale=args.downscale,
                drop_every=args.drop_every,
                maximum_frames=args.maximum_frames,
                pixels_per_module=args.pixels_per_module,
            )
        if args.command == "request-create":
            return create_request_files(
                args.identity,
                args.request,
                args.qr,
                password_file=args.password_file,
                unencrypted_private_key=args.unencrypted_private_key,
                lifetime=args.lifetime,
                maximum_object_size=args.maximum_object_size,
                overwrite=args.overwrite,
            )
        if args.command == "secure-pack":
            return secure_pack_file(
                args.input,
                args.request,
                args.output,
                media_type=args.media_type,
                application_profile=args.application_profile,
                chunk_size=args.chunk_size,
                high_confidentiality_padding=args.high_confidentiality_padding,
                sender_identity_path=args.sender_identity,
                sender_password_file=args.sender_password_file,
                overwrite=args.overwrite,
            )
        if args.command == "secure-open":
            return secure_open_file(
                args.input,
                args.request,
                args.identity,
                args.destination,
                password_file=args.password_file,
                replay_database=args.replay_database,
                trusted_sender_paths=args.trusted_sender,
                require_sender_authentication=args.require_sender_authentication,
                approve_save=args.approve_save,
                overwrite=args.overwrite,
            )
        if args.command == "slh-pack":
            return pack_slh_dsa_object(
                args.signature,
                args.message,
                args.output,
                parameter_set_name=args.parameter_set,
                mode_name=args.mode,
                digest_name=args.digest,
                context_hex=args.context_hex,
                public_key_path=args.public_key,
                public_key_id_hex=args.public_key_id,
                session_id_hex=args.session_id,
                overwrite=args.overwrite,
            )
        if args.command == "slh-inspect":
            return inspect_slh_dsa_object(args.input, as_json=args.json)
        if args.command == "slh-generate-stream":
            return generate_slh_dsa_stream_frames(
                args.input,
                args.output_directory,
                frame_count=args.frames,
                pixels_per_module=args.pixels_per_module,
                overwrite=args.overwrite,
            )
        if args.command == "slh-read-stream":
            return read_slh_dsa_stream_frames(
                args.inputs,
                args.output,
                overwrite=args.overwrite,
                as_json=args.json,
            )
        raise AssertionError(f"unhandled command: {args.command}")
    except (DmoftError, ImportError, OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
