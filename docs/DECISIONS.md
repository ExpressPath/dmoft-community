# Initial architecture decisions

## ADR-001: Python 3.11 reference implementation

Python has mature OpenCV and numerical tooling and supports fast protocol
experimentation. The package uses a `src/` layout to prevent tests from importing
an uninstalled working-tree package accidentally.

## ADR-002: Headless OpenCV in the core environment

`opencv-python-headless` avoids GUI-library coupling. Camera/display applications
can later depend on the core package and choose their own native or web UI.

## ADR-003: Confidence and erasure are first-class outputs

Camera colors are classified against observed per-frame/per-tile distributions.
The first classifier exposes the winning candidate, runner-up, distance margin,
and erasure decision. It intentionally does not pretend its conservative erasure
flag is a calibrated probability.

## ADR-004: Cryptography is not mocked

The secure path uses the native RFC 9180 HPKE implementation in `cryptography`,
ChaCha20-Poly1305, HKDF-SHA256, and Ed25519. If the native backend is unavailable,
secure modules fail closed. The project does not provide a fallback cipher.

## ADR-005: XF1 has its own identifier

The deterministic systematic XOR fountain is `DMOFT-XF1`. It is intentionally not
called RaptorQ because it does not implement RFC 6330 intermediate symbols,
precode, tuples, or mixed-field decoding. Frozen vectors prevent coefficient drift.

## ADR-006: Wire parsing is strict

CBOR maps have exact integer keys and deterministic encoding. Numeric wire fields
reject booleans and implicit conversions. Headers bind dimensions before payload
decoding, and local limits are checked before bulk allocation.

## ADR-007: RaptorQ is an injected trust boundary

The package owns RFC 6330 parameter/OTI validation and resource bounds but does
not auto-import a codec by package name. An application must explicitly inject a
reviewed FEC Encoding ID 6 backend, and malformed/non-systematic results fail
closed. This prevents an optional dependency from silently changing wire output.

## ADR-008: Denser optical profiles require physical evidence

C8-F and BW-D are executable experimental profiles selected by the protected
monochrome header. C4-R remains the default. Promotion is based on authenticated
reconstructed bytes per second across the physical matrix, not raw bits per cell.
