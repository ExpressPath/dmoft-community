import json
from pathlib import Path

import cv2
import pytest

from dmoft import cli
from dmoft.cli import main
from dmoft.container.cbor import canonical_cbor_dumps
from dmoft.optical import render_static_frame


def test_profile_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["profile", "--json"]) == 0
    captured = capsys.readouterr()
    profile = json.loads(captured.out)

    assert profile["name"] == "DMOFT-C4-R1"
    assert profile["profile_version"] == "0.1"
    assert profile["wire_protocol_version"] == "0.2"
    assert profile["colors"]["profile_id"] == "C4-R"


def test_profile_text(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["profile"]) == 0
    output = capsys.readouterr().out
    assert "profile 0.1" in output
    assert "wire protocol 0.2" in output


def test_adaptive_plan_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    measurement = tmp_path / "measurement.json"
    colors = {
        "red": [220, 35, 45],
        "green": [25, 165, 75],
        "blue": [35, 85, 215],
        "yellow": [235, 195, 30],
    }
    measurement.write_text(
        json.dumps(
            {
                "payload": {"kind": "slh-dsa-signature", "byte_count": 49856},
                "constraints": {"now_unix": 2000},
                "measurements": [
                    {
                        "candidate_id": "DMOFT-C4-R1",
                        "channel_context_id": "test-display/test-camera/baseline",
                        "calibration_revision": 1,
                        "observations": [
                            {
                                "label": label,
                                "mean_rgb": mean,
                                "covariance_rgb": [[25, 0, 0], [0, 25, 0], [0, 0, 25]],
                                "sample_count": 100,
                            }
                            for label, mean in colors.items()
                        ],
                        "frame_trials": 1000,
                        "accepted_frames": 990,
                        "symbol_trials": 100000,
                        "erased_symbols": 100,
                        "measured_fps": 10,
                        "projected_pixels_per_cell": 8,
                        "blur_sigma": 0.4,
                        "measured_at_unix": 1000,
                        "expires_at_unix": 3000,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    assert main(["adaptive-plan", str(measurement)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["selected_candidate_id"] == "DMOFT-C4-R1"
    assert report["wire_activation_allowed"] is True


def test_doctor(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_probe_crypto_backend", lambda: (True, "OK"))
    assert main(["doctor"]) == 0
    assert "development environment: OK" in capsys.readouterr().out


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit, match="0"):
        main(["--version"])
    assert "dmoft 0.4.0" in capsys.readouterr().out


def test_generate_and_read_lab_frame(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source = tmp_path / "payload.bin"
    frame = tmp_path / "frame.png"
    recovered = tmp_path / "recovered.bin"
    source.write_bytes(b"optical round trip")

    assert main(["generate-lab", str(source), str(frame), "--pixels-per-module", "8"]) == 0
    assert frame.is_file()
    assert "unencrypted" in capsys.readouterr().err

    assert main(["read-lab", str(frame), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["payload_length"] == len(source.read_bytes())
    assert report["cryptographically_authenticated"] is False

    assert main(["read-lab", str(frame), "--output", str(recovered)]) == 2
    assert not recovered.exists()
    capsys.readouterr()

    assert (
        main(
            [
                "read-lab",
                str(frame),
                "--output",
                str(recovered),
                "--allow-unauthenticated-output",
            ]
        )
        == 0
    )
    assert recovered.read_bytes() == source.read_bytes()
    assert "not cryptographically authenticated" in capsys.readouterr().err


def test_generate_lab_rejects_lossy_extension(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source = tmp_path / "payload.bin"
    source.write_bytes(b"x")

    assert main(["generate-lab", str(source), str(tmp_path / "frame.jpg")]) == 2
    assert "lossless" in capsys.readouterr().err


def test_read_lab_accepts_a_bounded_jpeg_capture(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    payload = b"captured laboratory frame"
    encoded, jpeg = cv2.imencode(
        ".jpg",
        render_static_frame(payload),
        [cv2.IMWRITE_JPEG_QUALITY, 100],
    )
    assert encoded
    capture = tmp_path / "capture.jpg"
    capture.write_bytes(jpeg.tobytes())

    assert main(["read-lab", str(capture), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["payload_length"] == len(payload)


def test_generate_and_read_protected_stream(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source = tmp_path / "container.dmoft"
    frames = tmp_path / "frames"
    frames.mkdir()
    recovered = tmp_path / "recovered.dmoft"
    source.write_bytes(_laboratory_container())

    assert (
        main(
            [
                "generate-stream",
                str(source),
                str(frames),
                "--frames",
                "1",
                "--pixels-per-module",
                "8",
            ]
        )
        == 0
    )
    assert (frames / "frame-000000.png").is_file()
    assert (frames / "stream-manifest.json").is_file()
    capsys.readouterr()

    assert (
        main(
            [
                "read-stream",
                str(frames),
                "--output",
                str(recovered),
                "--json",
            ]
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert recovered.read_bytes() == source.read_bytes()
    assert report["cryptographically_authenticated"] is False


def _laboratory_container() -> bytes:
    context = {
        0: "DMOFT-CONTEXT",
        1: 1,
        2: bytes(range(16)),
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


def test_slh_dsa_pack_inspect_generate_and_read_stream(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    message = tmp_path / "message.bin"
    signature = tmp_path / "signature.bin"
    public_key = tmp_path / "public-key.bin"
    packed = tmp_path / "signature.cbor"
    frames = tmp_path / "frames"
    recovered = tmp_path / "recovered.cbor"
    message.write_bytes(b"transaction bytes")
    signature.write_bytes(bytes(index % 251 for index in range(7_856)))
    public_key.write_bytes(bytes(range(32)))
    frames.mkdir()

    assert (
        main(
            [
                "slh-pack",
                str(signature),
                str(message),
                str(packed),
                "--parameter-set",
                "SLH-DSA-SHA2-128s",
                "--public-key",
                str(public_key),
                "--session-id",
                "00112233445566778899aabbccddeeff",
            ]
        )
        == 0
    )
    assert "not performed" in capsys.readouterr().err

    assert main(["slh-inspect", str(packed), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["parameter_set"] == "SLH-DSA-SHA2-128s"
    assert report["signature_bytes"] == 7_856
    assert report["structurally_validated"] is True
    assert report["cryptographically_verified"] is False
    assert report["application_context_bytes"] == 0
    assert report["bound_context_bytes"] > report["application_context_bytes"]
    assert report["replay_checked"] is False

    assert (
        main(
            [
                "slh-generate-stream",
                str(packed),
                str(frames),
                "--pixels-per-module",
                "8",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        main(
            [
                "slh-read-stream",
                str(frames),
                "--output",
                str(recovered),
                "--json",
            ]
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert report["cryptographically_verified"] is False
    assert recovered.read_bytes() == packed.read_bytes()


def test_slh_dsa_pack_rejects_wrong_signature_size(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    message = tmp_path / "message.bin"
    signature = tmp_path / "signature.bin"
    public_key = tmp_path / "public-key.bin"
    message.write_bytes(b"message")
    signature.write_bytes(bytes(10))
    public_key.write_bytes(bytes(32))

    assert (
        main(
            [
                "slh-pack",
                str(signature),
                str(message),
                str(tmp_path / "signature.cbor"),
                "--parameter-set",
                "SLH-DSA-SHA2-128s",
                "--public-key",
                str(public_key),
                "--session-id",
                "00112233445566778899aabbccddeeff",
            ]
        )
        == 2
    )
    assert "7856" in capsys.readouterr().err


def test_slh_cli_rejects_oversized_inputs_before_decode_or_pack(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    oversized_object = tmp_path / "oversized.cbor"
    oversized_object.write_bytes(bytes((64 * 1024) + 1))

    assert main(["slh-inspect", str(oversized_object)]) == 2
    assert "exceeds 65536 bytes" in capsys.readouterr().err
    frames = tmp_path / "oversized-frames"
    frames.mkdir()
    assert main(["slh-generate-stream", str(oversized_object), str(frames)]) == 2
    assert "exceeds 65536 bytes" in capsys.readouterr().err

    signature = tmp_path / "signature.bin"
    message = tmp_path / "message.bin"
    public_key = tmp_path / "public-key.bin"
    signature.write_bytes(bytes(7_857))
    message.write_bytes(b"message")
    public_key.write_bytes(bytes(32))
    assert (
        main(
            [
                "slh-pack",
                str(signature),
                str(message),
                str(tmp_path / "output.cbor"),
                "--parameter-set",
                "SLH-DSA-SHA2-128s",
                "--public-key",
                str(public_key),
                "--session-id",
                "00112233445566778899aabbccddeeff",
            ]
        )
        == 2
    )
    assert "exceeds 7856 bytes" in capsys.readouterr().err


def test_bounded_lab_password_and_request_inputs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    oversized_lab = tmp_path / "lab.bin"
    oversized_lab.write_bytes(bytes(10_081))
    assert main(["generate-lab", str(oversized_lab), str(tmp_path / "lab.png")]) == 2
    assert "exceeds 10080 bytes" in capsys.readouterr().err

    password = tmp_path / "password.txt"
    password.write_bytes(bytes(4_097))
    with pytest.raises(ValueError, match="exceeds 4096 bytes"):
        cli._read_password(password)
    password.write_bytes(b"unsafe\x00password")
    with pytest.raises(ValueError, match="NUL"):
        cli._read_password(password)

    request = tmp_path / "request.cbor"
    request.write_bytes(bytes(4_097))
    with pytest.raises(ValueError, match="exceeds 4096 bytes"):
        cli._load_receiver_request(request)
