# DMOFT FIPS 205 SLH-DSA fast lane — version 1

Status: experimental application profile over the DMOFT revision 0.2 optical transport.
This profile is domain-separated from `DMOFT-CONTAINER` and carries no filename,
MIME type, compression header, encryption key, private key, or executable instruction.

The normative implementation is `dmoft.slh_dsa`. The parameter values below come
from [NIST FIPS 205, Table 2](https://doi.org/10.6028/NIST.FIPS.205).

## Scope and trust boundary

The fast lane transports an SLH-DSA signature produced by an external implementation.
It performs deterministic encoding, exact parameter/length validation, message and
public-key binding, inner RS protection, and systematic outer-FEC streaming. It does
not implement key generation or signing.

The compact object is intentionally not receiver-bound encrypted. Anyone who records
the optical stream can recover the parameter set, signature length, session-bound context,
message digest, public-key identifier, signature, and any untrusted embedded public-key hint.
Applications that need signature or metadata confidentiality must transport this object as
payload inside the receiver-bound encrypted-container profile instead of displaying the fast
lane directly.

Structural validation proves only that the object is well-formed. Cryptographic
acceptance requires the exact original message, the matching public key, and a vetted
FIPS 205 verifier supplied through `SlhDsaVerificationProvider`. CRC and FEC are not
authentication mechanisms.

## Frozen parameter identifiers

The numeric IDs are DMOFT wire identifiers. The names and sizes are the standardized
FIPS 205 values. A raw public key is `PK.seed || PK.root` and is exactly `2n` bytes.

| ID | FIPS 205 parameter set | Category | n | Public key | Signature |
|---:|---|---:|---:|---:|---:|
| 1 | `SLH-DSA-SHA2-128s` | 1 | 16 | 32 | 7,856 |
| 2 | `SLH-DSA-SHA2-128f` | 1 | 16 | 32 | 17,088 |
| 3 | `SLH-DSA-SHA2-192s` | 3 | 24 | 48 | 16,224 |
| 4 | `SLH-DSA-SHA2-192f` | 3 | 24 | 48 | 35,664 |
| 5 | `SLH-DSA-SHA2-256s` | 5 | 32 | 64 | 29,792 |
| 6 | `SLH-DSA-SHA2-256f` | 5 | 32 | 64 | 49,856 |
| 7 | `SLH-DSA-SHAKE-128s` | 1 | 16 | 32 | 7,856 |
| 8 | `SLH-DSA-SHAKE-128f` | 1 | 16 | 32 | 17,088 |
| 9 | `SLH-DSA-SHAKE-192s` | 3 | 24 | 48 | 16,224 |
| 10 | `SLH-DSA-SHAKE-192f` | 3 | 24 | 48 | 35,664 |
| 11 | `SLH-DSA-SHAKE-256s` | 5 | 32 | 64 | 29,792 |
| 12 | `SLH-DSA-SHAKE-256f` | 5 | 32 | 64 | 49,856 |

## Deterministic CBOR object

The root is an exact integer-keyed map. RFC 8949 deterministic length-first encoding
is mandatory. Unknown/missing keys, tags, indefinite-length items, duplicate keys,
non-minimal integers, floats, trailing bytes, and non-canonical map ordering are rejected.

| Key | Type | Meaning |
|---:|---|---|
| 0 | text | exact magic `DMOFT-SLHDSA-FAST` |
| 1 | uint | profile version `1` |
| 2 | uint | parameter-set ID from the table above |
| 3 | bytes(16) | pre-established one-time optical session ID |
| 4 | uint | signature mode: pure `0`, prehash `1` |
| 5 | bytes(37..255) | exact domain- and session-bound FIPS 205 context |
| 6 | uint | message-digest/prehash algorithm ID |
| 7 | bytes | digest of the exact original message |
| 8 | bytes(32) | domain-separated public-key identifier |
| 9 | bytes | raw signature with the exact parameter-set length |
| 10 | bytes/null | optional untrusted raw public-key transport hint |

The object is capped at 65,536 bytes before CBOR allocation. The current largest
standard signature fits this bound. Callers may configure a lower receiver bound.

## Session creation and signing context

The receiver/application establishes a fresh 16-byte session ID before signing and retains it
independently of the received optical object. `create_fast_lane_transfer` never generates a
session after the signature exists and requires the caller to provide it explicitly.

The only accepted FIPS 205 context is:

```text
"DMOFT-SLHDSA-FAST-v1\0" || session_id || application_context
```

`bind_signing_context` constructs this value. The fixed prefix plus session consumes 37 of the
FIPS 205 maximum 255 context bytes, leaving at most 218 application-context bytes. The signer
must sign with this complete bound context. Parsing rejects an unbound context or a context
bound to a different field-3 session. Generic signatures created without this context are not
fast-lane signatures and must be transported as ordinary payload using the general encrypted
container profile.

Session binding prevents a valid signature from being substituted into a different expected
session. It does not prevent replay of the exact same session. The receiving application must
retain a one-time session/request record and, only after successful external verification,
atomically consume that session in persistent replay storage before accepting the operation.

## Mode and message consistency

Both pure SLH-DSA and HashSLH-DSA use the bound context above. The digest algorithm IDs are:

| ID | Name | Output | Prehash meaning |
|---:|---|---:|---|
| 1 | SHA-256 | 32 bytes | FIPS 205 `SHA-256(M)` |
| 2 | SHA-512 | 64 bytes | FIPS 205 `SHA-512(M)` |
| 3 | SHAKE128 | 32 bytes | FIPS 205 `SHAKE128(M, 256)` |
| 4 | SHAKE256 | 64 bytes | FIPS 205 `SHAKE256(M, 512)` |

Field 7 is untrusted transport-consistency metadata. For prehash mode its bytes equal the
selected FIPS 205 `PH(M)`; SHA-256 and SHAKE128 are accepted only with category 1 parameter
sets. `digest_message` may reject a mismatched message early but never establishes signature
validity. The external provider always receives the complete original message, bound context,
and prehash identifier and must recompute `PH(M)` itself inside its approved verification path.
For pure mode the provider likewise verifies the complete message, never field 7.

The public-key identifier is:

```text
SHA-256(
  "DMOFT-SLHDSA-PKID-v1\0"
  || U8(parameter_set_id)
  || raw_public_key
)
```

If field 10 is present, its exact size and identifier are checked during parsing, but
it remains attacker-controlled transport data and must never establish trust. Every call
to `verify_with_provider` requires a separate keyword-only `trusted_public_key` supplied
by the application from an authenticated trust store or another policy-approved source.
The trusted key's exact parameter-set size and identifier are checked. When field 10 is
present, it must also be byte-for-byte equal to that trusted key. Omitting the explicit
trust anchor is an API error even when field 10 is present.

## Optical mapping

The canonical object bytes are passed directly to `DynamicTransferGenerator` with
the same 16-byte session ID as field 3. Source symbols are emitted before repair
symbols. DMOFT-XF1 supplies cross-frame repair; RS(240,200), spatial interleaving,
color confidence, and erasures protect each frame. The receiver rejects a mismatch
between the optical-header session and field 3 after reconstruction. The receiver applies the
smaller of its general object limit and the 65,536-byte fast-lane limit while accepting the first
frame header, before allocating the outer decoder.

The Community API accepts decoded packets or caller-supplied image arrays. The CLI
reads lossless captured PNGs. Neither API opens a camera device or requests live
camera permission.

## Acceptance sequence

```text
protected image frames
  -> optical header and inner-FEC validation
  -> DMOFT-XF1 reconstruction
  -> bounded canonical-CBOR parse
  -> exact parameter/signature/key length checks
  -> optical/object session equality
  -> receiver-retained expected session equality
  -> signing-context domain and session equality
  -> message digest equality
  -> caller-supplied trusted public-key size, identifier, and hint equality
  -> external FIPS 205 provider recomputes PH and verifies message + bound context
  -> atomically consume one-time session in persistent replay storage
  -> application acceptance
```

No earlier step may be represented as cryptographic signature verification.
