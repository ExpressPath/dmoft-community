# Development guide

## Engineering boundaries

The package keeps four concerns separate:

1. `optical`: detection, geometry, calibration, confidence, and color erasures;
2. `fec`: frame-local Reed–Solomon and stream-level XF1 reconstruction;
3. `container` and `crypto`: canonical schemas, compression, receiver binding,
   chunk authentication, signatures, and limits;
4. `receiver` and `workflow`: replay resistance, approval, and atomic output.

Never bypass a boundary by treating CRC/FEC as authentication or by writing outer-
FEC output as plaintext.

## Implemented milestones

### M1 — Static optical laboratory

- [x] frozen C4-R1 geometry and reserved-cell map
- [x] finders, timing, global strip, local pilots, and 0.75 color cores
- [x] border detection, homography, orientation, and camera-style decoding
- [x] confidence-aware Mahalanobis classification and erasures

### M2 — Inner FEC

- [x] fully specified shortened RS(240,200)
- [x] column-major byte interleaving
- [x] conservative color-cell to byte-erasure mapping
- [x] shortened RS(84,60) monochrome transport header
- [x] CRC checks after correction and golden vectors

### M3 — Dynamic stream

- [x] deterministic `DMOFT-XF1` wire profile and vectors
- [x] balanced source blocks, systematic bundles, and unlimited repairs
- [x] out-of-order reconstruction, duplicates, ranks, and resource budgets
- [x] static/hybrid/dynamic semantics and advisory feedback

Here, “hybrid” is the optical mode that combines a static base frame with a
dynamic repair stream. It does not mean a LAN, Wi-Fi, Bluetooth, USB, or other
network transport.

### M4 — Secure container and output

- [x] receiver-request QR and one-use nonce
- [x] RFC 9180 HPKE receiver binding
- [x] canonical encrypted manifest and independently authenticated chunks
- [x] optional trusted Ed25519 sender verification
- [x] bounded decompression, metadata hardening, and replay persistence
- [x] explicit approval, temporary output, and atomic final move

### M5 — Validation still required

- [x] deterministic synthetic channel benchmark API
- [x] arbitrary-radix research mapper for 2..16 optical states
- [x] deterministic reversible spatial/temporal mask optimizer
- [x] measured, payload-aware adaptive candidate decision reports
- [ ] execute and publish the complete real-device/environment matrix
- [ ] implement and benchmark negotiated BW-D fallback
- [ ] implement C8-F only if authenticated throughput improves
- [ ] add production camera/display applications and optical feedback capture (Pro scope)
- [ ] independent protocol and cryptographic security review

## Definition of done

```powershell
.\scripts\check.cmd
```

This runs formatting, linting, strict type checking, and tests with the configured
coverage threshold. Native-backend modules are excluded from the local optical
coverage denominator because this workstation's application policy blocks them.
Cryptographic tests must run—not skip—on a release builder:

```powershell
.\scripts\check-secure.cmd
```

An OS-policy skip is acceptable for local optical work but is never release evidence.

Generated images, videos, and result tables belong under ignored `artifacts/`.
Physical records must follow [BENCHMARKING.md](BENCHMARKING.md).
