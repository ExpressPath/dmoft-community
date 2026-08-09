# Phase 1 static laboratory frame — frozen revision 0.1

## Status and scope

This document freezes the first image-generation and image-reading contract used
by the reference implementation. It is a **laboratory transport**, not the final
secure DMOFT wire protocol. Its CRC values detect accidental corruption; they do
not provide cryptographic authentication.

All multi-byte integers are unsigned and big-endian. All bit streams are emitted
most-significant bit first. Logical coordinates start at the top-left of the
active square, excluding the quiet zone.

## Logical geometry

| Region | Exact value |
|---|---:|
| Complete image | 240 × 240 modules |
| Quiet zone | 4 modules on every side |
| Active square | 232 × 232 modules |
| Border | 1 black module around active square |
| Finder patterns | Three QR-style 7 × 7 patterns |
| Header origin and size | `(4, 13)`, 224 × 12 modules |
| Header physical bit | 2 × 2 monochrome modules |
| Calibration strip | `(14, 3)`, 204 × 7 cells |
| Timing markers | row 26 and column 229 |
| Data region | `(4, 28)`, 224 × 192 cells |
| Calibration tile | 8 × 8 cells |
| Pilots per tile | Four, one palette state at each corner |
| Colored-core ratio | 0.75 |
| Payload symbol capacity | 40,320 C4 symbols |
| Payload byte capacity | 10,080 bytes |

Finder origins are `(3,3)`, `(222,3)`, and `(3,222)`. A finder is black on its
outer ring, white on its next ring, and black in its central 3 × 3 square.

The data region contains 28 × 24 tiles. Each tile reserves these local offsets:

| Offset | Known C4 symbol |
|---|---:|
| `(0,0)` | 0 |
| `(7,0)` | 1 |
| `(0,7)` | 2 |
| `(7,7)` | 3 |

The remaining 60 cells are payload cells. Tiles are traversed row-major, then
cells within a tile are traversed row-major. Pilot positions are skipped. Unused
payload cells receive deterministic SHAKE-256 filler using the domain string
`DMOFT-LAB-PADDING-v1\0` followed by the payload. This avoids long periodic color
bands; filler cells are never returned by the decoder and provide no secrecy.

## C4 rendering palette

The generator currently renders these RGB references:

| Symbol | RGB |
|---:|---:|
| 0 | `(220, 35, 45)` |
| 1 | `(25, 165, 75)` |
| 2 | `(35, 85, 215)` |
| 3 | `(235, 195, 30)` |

These are display values only. A receiver must not classify camera samples by
comparing them directly with these constants. The guard is white in revision 0.1.

## Monochrome header

The canonical header is 24 bytes:

| Offset | Size | Field | Revision 0.1 value or meaning |
|---:|---:|---|---|
| 0 | 4 | `protocol_magic` | ASCII `DMOF` |
| 4 | 1 | `protocol_major` | 0 |
| 5 | 1 | `protocol_minor` | 1 |
| 6 | 1 | `frame_type` | 0, static laboratory frame |
| 7 | 1 | `color_profile` | 1, C4-R |
| 8 | 1 | `geometry_profile` | 1, this frozen layout |
| 9 | 1 | `flags` | 0 unless explicitly defined later |
| 10 | 2 | `reserved` | Must be zero |
| 12 | 4 | `payload_length` | 0–10,080 bytes |
| 16 | 4 | `payload_crc32` | CRC32 of recovered payload |
| 20 | 4 | `header_crc32` | CRC32 of header bytes 0–19 |

The 192 canonical bits are emitted as three complete, spatially separated copies.
The decoder takes a majority vote for each bit position. The resulting 576 bits
occupy the first 576 of the header region's 672 physical bit blocks. Remaining
blocks contain a deterministic monochrome filler pattern. Triple voting is an
explicit Phase 1 mechanism and is not the planned Reed–Solomon header code.

## Generation algorithm

1. Reject payloads larger than 10,080 bytes.
2. Build and CRC-protect the 24-byte header.
3. Render the quiet zone, continuous black border, three finders, header, and
   timing markers.
4. Render repeated global palette references in the calibration strip.
5. Convert payload bytes to two-bit symbols, MSB first.
6. For each 8 × 8 tile, render four known pilots and then its payload cells.
7. Render each color only in the central 0.75 of its cell, leaving a symmetric white guard.
   The reference renderer requires at least eight pixels per module.
8. Export losslessly as PNG. The laboratory reader accepts bounded PNG or JPEG captures;
   protected stream and receiver-request inputs accept PNG only.

## Reading algorithm

1. Before decompression, bound the encoded byte count and parse PNG/JPEG dimensions.
   Recheck decoded dimensions and caller-supplied arrays before conversion or copying,
   then convert the input to 8-bit BGR and derive an Otsu-thresholded monochrome image.
2. Find convex quadrilateral candidates covering at least 5% of the image.
3. Consider at most the 16 largest candidates. Perspective-normalize each to six
   pixels per active module.
4. Try all four rotations. A candidate is accepted only when majority-decoded
   header fields and header CRC are valid and the three finder patterns score at
   least 0.88.
5. Sample the central 50% of every normalized cell.
6. Estimate each global RGB mean and covariance from the known calibration strip.
   Add a variance floor of 36 before inversion to prevent singular and overfitted
   models. Reject any pair of palette means separated by fewer than 24 RGB units.
7. For every tile, sample all four pilots. Blend direct pilot observations (0.65)
   with globally estimated means after a shared local shift (0.35).
8. Classify all tile payload cells using vectorized Mahalanobis distance. Preserve
   the best state, second state, and distance margin.
9. Mark a cell as an erasure when the margin is below the C4-R threshold of 2.0.
10. Phase 1 rejects a frame containing any erasure because inner FEC is not yet
    defined. It never silently substitutes an uncertain state.
11. Reassemble bytes and require the payload CRC32 to match the header.

The decoder returns bytes in memory along with rotation, finder score, confidence,
and erasure statistics. CRC success still does not mean cryptographic authenticity.

## CLI safety contract

`generate-lab` states that its visual output is unencrypted. `read-lab` inspects a
frame without writing recovered bytes by default. Writing requires the explicit
`--allow-unauthenticated-output` option, uses a same-directory temporary file and
atomic replacement, and reports that the result is unauthenticated.

## Deliberately deferred

- Real QR bootstrap payload
- Reed–Solomon inner FEC and spatial interleaving
- Fountain/RaptorQ outer FEC
- Dynamic frames and feedback
- ReceiverRequest/KEM/KDF/chunked AEAD container
- Authenticated manifest and safe final-file approval workflow

Those layers must be added from fixed schemas and test vectors; they must not
reinterpret this laboratory CRC as a security mechanism.
