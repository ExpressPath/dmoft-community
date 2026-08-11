# DMOFT Community

DMOFT Community is the Apache-2.0 reference implementation of the **Dynamic Multicolor
Optical File Transfer Protocol**. It transfers a receiver-bound encrypted file
using a display, captured images, and local computation only. It generates optical
frames and decodes image files or caller-supplied image arrays. It deliberately does
not open a camera device, request browser camera permission, or contain paid-license
code.

The implemented reliability-first path is:

```text
Receiver-request QR
  -> canonical encrypted container
  -> systematic DMOFT-XF1 symbols
  -> RS-protected C4 optical frames
  -> confidence-aware camera decoding
  -> out-of-order fountain reconstruction
  -> HPKE/AEAD authentication
  -> explicit approval and atomic file output
```

This is pre-standardization software. Do not use it for production wallet,
credential, payment, or safety-critical transfers.

## Implemented

- Monochrome border, three finders, timing markers, orientation, and perspective correction
- C4-R cells with a 0.75 colored core, neutral guard, global references, and four local pilots
- Mahalanobis color classification, confidence margins, and erasures
- Shortened RS(84,60) monochrome headers and interleaved RS(240,200) payload protection
- Deterministic `DMOFT-XF1` systematic XOR fountain code with balanced source blocks
- RFC 6330 OTI/payload-ID derivation and a fail-closed RaptorQ backend adapter contract
- Static, hybrid, and unlimited repair-stream generation
- Out-of-order frames, dropped-frame repair, duplicate handling, and feedback models
- Canonical CBOR receiver requests, manifests, and encrypted containers
- RFC 9180 HPKE Base mode with X25519/HKDF-SHA256/ChaCha20-Poly1305
- Independently derived chunk AEAD keys/nonces and optional Ed25519 sender authentication
- Preflight-bounded PNG/JPEG decoding, bounded Zstandard decompression, strict metadata
  validation, replay storage, and atomic output
- Synthetic authenticated-throughput benchmark harness
- Immutable physical-device benchmark plans, observation ledgers, and safety summaries
- Measured PrismGlyph planner with arbitrary-radix mapping and reversible color masks
- Experimental C8-F and BW-D profile registry with full synthetic render/decode round trips
- Compact FIPS 205 SLH-DSA signature fast lane for all 12 approved parameter sets
- Exact SLH-DSA signature/public-key dimensions, pure/prehash metadata, session-bound context,
  message consistency digest, optional untrusted public-key hint, systematic optical streaming,
  and strict canonical-CBOR parsing

The SLH-DSA profile transports and structurally validates signatures created elsewhere.
It does not implement SLH-DSA signing and never reports cryptographic verification unless
the caller supplies a vetted external FIPS 205 verification provider.
The compact object is not encrypted or bound to a receiver identity: an optical observer can see
its parameter set, signature length, session-bound signing context, key identifier, message
digest, signature bytes, and any untrusted embedded public-key hint. Use the receiver-bound
encrypted-container flow when those values require confidentiality.

`C8-F` and `BW-D` are executable experimental profiles, not production defaults.
The RFC 6330 integration validates parameters and isolates an injected codec, but
the package does not bundle or claim a conformant RaptorQ codec; `DMOFT-XF1`
remains the default frozen custom code. Live camera access, a production camera
UI, and collection of the physical cross-device benchmark matrix remain outside
Community. See the separate design and implementation documents before enabling
an experimental profile.

## Community and Pro boundary

Community contains the complete interoperable optical protocol, receiver-bound encryption,
frame generation, captured-image decoding, CLI, and SLH-DSA fast lane. The separately licensed
Pro product may add live camera acquisition, guided capture, adaptive device tuning, local-network
acceleration, fleet policy, and commercial support. Security fixes and the on-wire protocol are
not intentionally weakened or hidden in Community.

## Install

Python 3.11 or newer is required.

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[dev]"
.\.venv\Scripts\dmoft doctor
.\scripts\check.cmd
```

On this workstation, Windows Application Control may block cryptography's native
`_cffi_backend`. Optical and FEC commands still work, but secure commands require
that the OS permit the signed Python native dependency. `dmoft doctor` reports
this separately and never claims secure readiness when the backend is unavailable.

## Optical laboratory commands

```powershell
dmoft generate-lab .\examples\phase1-payload.txt .\artifacts\lab.png
dmoft read-lab .\artifacts\lab.png --json
```

The Phase 1 laboratory frame is deliberately unencrypted. Writing its recovered
bytes requires `--allow-unauthenticated-output`.

## FIPS 205 SLH-DSA fast lane

Create and retain a one-time 16-byte session ID first. The approved external implementation must
sign using the exact FIPS 205 context returned by `bind_signing_context(session_id,
application_context)`. Only then may Community package the signature and render its
systematic-first stream:

```powershell
dmoft slh-pack signature.bin message.bin signature.cbor `
  --parameter-set SLH-DSA-SHA2-128s --mode pure `
  --public-key public-key.bin `
  --session-id 00112233445566778899aabbccddeeff
dmoft slh-inspect signature.cbor --json
dmoft slh-generate-stream signature.cbor .\signature-frames
```

The receiver reads already-captured PNG files. This command performs optical reconstruction and
structural validation, not signature verification:

```powershell
dmoft slh-read-stream .\captured-signature-frames `
  --output received-signature.cbor --json
```

Applications call `verify_with_provider(..., expected_session_id=...,
trusted_public_key=...)` with receiver-retained session state, the exact message, an explicitly
supplied key from an authenticated trust store, and a vetted external FIPS 205 provider. The
provider receives the complete message and bound context and must recompute any prehash itself.
An embedded field-10 public key is only an untrusted transport hint. A persistent replay cache
must atomically consume the one-time session after successful verification; context binding alone
does not reject replay of the same session. Existing generic signatures that were not created
with the required bound context must use the general encrypted-container flow. See
[the fast-lane wire profile](docs/SLH_DSA_FAST_LANE_V1.md).

## Secure end-to-end flow

Create a one-use receiver request. The password file should contain only the PEM
password and must be protected by the operating system.

```powershell
dmoft request-create receiver.pem request.cbor request.png `
  --password-file .\receiver-password.txt
```

On the sender, encrypt a file for that request and render the initial systematic
plus 20% repair frames:

```powershell
dmoft secure-pack secret.pdf request.png transfer.dmoft
dmoft generate-stream transfer.dmoft .\frames
```

On the receiver, reconstruct ciphertext from captured PNGs, then authenticate and
explicitly approve the final save:

```powershell
dmoft read-stream .\captured-frames --output reconstructed.dmoft --json
dmoft secure-open reconstructed.dmoft request.cbor receiver.pem .\received `
  --password-file .\receiver-password.txt --approve-save
```

`read-stream` writes only the still-encrypted container. `secure-open` is the sole
CLI path that writes plaintext; it requires receiver authentication, replay-cache
consumption, explicit approval, and an atomic same-directory move. Its default replay
database is kept in the platform's private per-user state directory, outside the selected
plaintext destination. An explicit `--replay-database` remains supported; the database and
its SQLite journal sidecars are always protected from authenticated output replacement.

## Development checks

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-github-auth.ps1
.\.venv\Scripts\python -m ruff format --check .
.\.venv\Scripts\python -m ruff check .
.\.venv\Scripts\python -m mypy -p dmoft
.\.venv\Scripts\python -m pytest --cov=dmoft --cov-report=term-missing
```

Publishing authentication is keyring-backed and must not be stored in the
repository. See [GitHub authentication](docs/GITHUB_AUTHENTICATION.md).

See [the executable wire contract](docs/WIRE_PROTOCOL_V0.2.md),
[the RaptorQ integration contract](docs/design/RAPTORQ_RFC6330_PROFILE.md),
[the experimental optical profiles](docs/design/OPTICAL_PROFILES_C8_BW.md),
[the adaptive PrismGlyph design](docs/design/ADAPTIVE_PRISMGLYPH_V0.3.md),
[the adaptive measurement input](docs/design/ADAPTIVE_PLAN_INPUT.md),
[the adaptive implementation boundary](docs/implementation/ADAPTIVE_PRISMGLYPH_PLANNER.md),
[the FIPS 205 fast-lane profile](docs/SLH_DSA_FAST_LANE_V1.md),
[security notes](docs/SECURITY.md), [benchmark guide](docs/BENCHMARKING.md), and
[the frozen Phase 1 laboratory format](docs/STATIC_FRAME_LAB_V0.1.md).
