# DMOFT executable wire contract — revision 0.2

Status: experimental and pre-standardization. Multi-byte integers are unsigned
big-endian unless a section explicitly says otherwise. Receivers reject unknown
identifiers, non-zero reserved fields, non-canonical CBOR, inconsistent lengths,
and values above local resource limits before allocating bulk buffers.

## Layering

```text
plaintext file
  -> optional Zstandard compression
  -> encrypted manifest + independently authenticated chunks
  -> canonical encrypted container
  -> DMOFT-XF1 source/repair symbols (default)
  -> interleaved RS(240,200)
  -> C4-R color cells and local pilots
  -> camera image
```

FEC is never an authenticity mechanism. A reconstructed object contributes zero
effective throughput until the secure container authenticates for the retained
receiver request and private key.

## Frozen numeric identifiers

| Category | Identifier | Value |
|---|---|---:|
| geometry | `C4_R1` | 1 |
| color | `C4_R` | 1 |
| color | `C8_F` (experimental) | 2 |
| color | `BW_D` (experimental) | 3 |
| inner FEC | `RS_240_200_INTERLEAVED` | 1 |
| outer FEC | `DMOFT_XF1` | 1 |
| outer FEC | `RAPTORQ_RFC6330` (experimental adapter) | 2 |
| crypto | HPKE X25519/HKDF-SHA256/ChaCha20-Poly1305 | 1 |
| compression | `NONE` | 0 |
| compression | `ZSTD` | 1 |

Transport frame types are base 0, systematic 1, and repair 2. Transfer modes are
static 0, hybrid 1, and dynamic 2. The transport magic is ASCII `DMOF`; its
version bytes are 0 and 2.

## Receiver request

The monochrome QR contains `DMOFTREQ1:` followed by unpadded base64url canonical
CBOR. The CBOR map uses integer keys:

| Key | Value |
|---:|---|
| 0 | `DMOFT-REQUEST` |
| 1 | request schema version 1 |
| 2 | 32-byte X25519 receiver public key |
| 3 | 32-byte SHA-256 receiver key identifier |
| 4 | 32-byte one-use request nonce |
| 5 | supported geometry identifiers |
| 6 | supported color identifiers |
| 7 | supported crypto-suite identifiers |
| 8 | supported compression identifiers |
| 9 | maximum plaintext object size |
| 10 | request expiration Unix time |

Requests have a maximum one-hour lifetime. Capability arrays are non-empty,
unique, bounded integer arrays. The receiver key identifier is recomputed from
the public key, and `NONE` compression plus crypto suite 1 are mandatory.

## Secure container

CBOR uses the RFC 8949 deterministic length-first form produced by `cbor2`
canonical mode. Maps use exact integer key sets. Indefinite forms, duplicate
keys, tags, floats, trailing bytes, non-minimal integers, and excessive nesting
are rejected.

The public container map has keys 0 through 8:

```text
0  "DMOFT-CONTAINER"
1  schema version 1
2  bounded public transport context
3  RFC 9180 HPKE Base-mode encapsulation and ciphertext
4  encrypted manifest
5  array of independently authenticated encrypted chunks
6  null (public sender identifier is forbidden)
7  container HMAC-SHA256
8  optional Ed25519 signature
```

The file master key is 32 random bytes transported inside HPKE suite
X25519/HKDF-SHA256/ChaCha20-Poly1305. Manifest and per-chunk 32-byte keys plus
12-byte nonces are independently derived by HKDF-SHA256 with frozen domain strings,
the public-context digest, and the chunk index. Chunk AAD binds the session,
request, index, total count, plaintext chunk length, and encrypted-manifest digest.
Nonce reuse is prevented by a fresh file master key and session ID plus distinct
derivation domains and chunk indices.

The encrypted manifest includes the sanitized logical name, media type, original,
compressed, and padded sizes, compression mode, chunk dimensions, plaintext
SHA-256 digest, application profile, optional sender identifier, timestamps,
permission policy, and expected output behavior. No local path is transported.

## C4-R1 geometry

The logical image is 240 by 240 modules including a four-module quiet zone. Its
232 by 232 active square contains a black border, three 7 by 7 finders, a 672-bit
monochrome header region, timing markers, a global color strip, and a 224 by 192
data-cell region. Data cells are divided into 8 by 8 tiles. Four corner cells in
each tile are known local pilots, leaving 40,320 payload color cells or 10,080 raw
encoded bytes.

Each C4 cell carries two bits. The colored core is 0.75 of the cell pitch and the
remaining neutral white area is the guard. The reference rasterizer requires at
least eight pixels per module so both sides retain guard pixels. Bytes map
MSB-first into four cells.

## Protected transport header

The header message is exactly 60 bytes. RS(84,60) adds 24 parity bytes; its 84
bytes map MSB-first to all 672 monochrome 2 by 2 header blocks.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 4 | magic `DMOF` |
| 4 | 1 | protocol major 0 |
| 5 | 1 | protocol minor 2 |
| 6 | 1 | frame type |
| 7 | 1 | transfer mode |
| 8 | 16 | session ID |
| 24 | 4 | frame sequence number |
| 28 | 2 | source block number (SBN) |
| 30 | 4 | first encoding symbol identifier (ESI) |
| 34 | 2 | bundled symbol count |
| 36 | 2 | symbol size `T` |
| 38 | 2 | source block count `Z` |
| 40 | 4 | encrypted object length `F` |
| 44 | 1 | geometry profile |
| 45 | 1 | color profile |
| 46 | 1 | inner-FEC profile |
| 47 | 1 | outer-FEC profile |
| 48 | 1 | calibration revision |
| 49 | 1 | flags; zero in revision 0.2 |
| 50 | 2 | unencoded payload length |
| 52 | 4 | payload CRC32 |
| 56 | 4 | header CRC32 over bytes 0..55 |

Header byte erasures can be supplied from uncertain monochrome blocks. The wire
tests freeze a complete 84-byte codeword vector.

## Inner FEC and interleaving

The payload code is a shortened systematic RS(240,200):

```text
mother code       RS(255,215)
shortening        remove 15 leading zero data symbols
field             GF(2^8)
primitive poly    0x11D
generator         0x02
first root        0
layout            200 data bytes || 40 parity bytes
correction bound  2 * unknown errors + known erasures <= 40
```

The final source block is zero-padded to 200 bytes. Multiple 240-byte codewords
are interleaved column-major before color mapping. If any of a byte's four C4
cells is erased, that interleaved byte is conservatively supplied to RS as a
known erasure. Payload CRC32 is checked after correction; final AEAD is still
mandatory.

The maximum unencoded payload per C4-R1 frame is 8,400 bytes. With the default
512-byte outer symbol, a frame bundles at most 16 consecutive ESIs from one source
block and never crosses the systematic/repair boundary.

Experimental C8-F and BW-D retain the same monochrome geometry/control layer but
use profile-specific palette, guard, pilot count, bits per cell, capacity, and
erasure-to-byte mapping. Their executable contract is defined in
`design/OPTICAL_PROFILES_C8_BW.md`; neither profile is promoted to the default
without physical benchmark evidence.

## DMOFT-XF1 outer FEC

`DMOFT-XF1` is a custom systematic XOR fountain profile, not RaptorQ:

```text
field                        GF(2)
symbol size T                64..4096, divisible by 16; default 512
source symbols per block K   1..1024
SBN                          uint16
ESI                          uint32
systematic ESI               0..K-1
repair ESI                   K and above
```

For `Kt = ceil(F/T)`, `Z = ceil(Kt/1024)`. `Kt` is balanced across `Z` consecutive
blocks: the first remainder blocks contain one additional symbol. Only the final
global symbol is right-padded.

Repair degrees use a fixed-point robust-Soliton CDF with `c=1/10`, `delta=1/20`,
80-digit Decimal arithmetic, half-even context rounding, and a `2^64` total. The
coefficient seed is:

```text
"DMOFT-XF1-COEFFICIENTS-v1\0" || session_id || U16BE(SBN) || U16BE(K) || U32BE(ESI)
```

SHA-256 counter blocks supply unsigned 64-bit words. Unbiased rejection sampling
and Floyd sampling choose sorted unique neighbors. Published CDF, neighbor, and
repair-payload vectors are executable in `tests/test_fountain.py`.

The decoder performs incremental highest-pivot Gaussian elimination on coefficient
and payload integers. Completion means rank `K` for every block, never merely
receiving `K` symbols. It retains at most `K` independent rows and applies a
processed-symbol budget.

Outer-FEC identifier 2 reserves the constrained RFC 6330 integration described in
`design/RAPTORQ_RFC6330_PROFILE.md`. Community serializes OTI/payload IDs and
validates an explicitly injected backend. No conformant codec is bundled, so this
identifier must fail closed unless the application supplies a reviewed backend.

## Stream semantics

1. Emit systematic symbols by ascending SBN then ESI.
2. The first frame is base frame and sequence zero.
3. Emit `ceil(K/5)` initial repair symbols per block.
4. Continue repair ESIs round-robin until authenticated feedback, timeout, or stop.
5. Frames may arrive out of order. Exact duplicates are idempotent; sequence reuse
   with different content is rejected.

Static mode is legal only when every source symbol fits in one base frame. Hybrid
is the default otherwise. Feedback is advisory and session-bound; it can prioritize
repair blocks or stop a completed stream.

## Safe receiver ordering

```text
outer-FEC reconstruction
  -> bounded canonical-container parsing
  -> receiver-bound HPKE open
  -> container MAC and optional trusted sender signature
  -> authenticated manifest
  -> chunk-by-chunk AEAD verification
  -> bounded decompression
  -> whole-file digest
  -> persistent replay consumption
  -> explicit user approval
  -> same-directory temporary file and atomic replacement
```

The receiver rejects path components, control/format characters, non-NFC names,
Windows reserved names, unsafe MIME/application identifiers, inconsistent sizes,
excessive expansion, expiration, and reused sessions. It never executes or imports
recovered content automatically.
