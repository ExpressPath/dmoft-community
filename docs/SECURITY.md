# Security status and threat model

DMOFT is experimental. The cryptographic construction uses standard primitives,
but the complete protocol has not received an independent security audit or broad
physical-device validation.

## Intended guarantees

- A passive recording contains receiver-bound ciphertext, not the decryption key.
- HPKE binds the file master key to the retained receiver private key and request.
- Manifest and chunk AEAD bind session, request, index, count, sizes, and manifest.
- Optional Ed25519 verification authenticates a sender only when its key is already
  present in the receiver's trust store.
- CRC and FEC failures cannot authorize output; only cryptographic authentication can.
- A persistent cache prevents successful session/request replay through the safe workflow.
- A full replay cache fails closed rather than evicting still-live replay records.
- Plaintext output requires an explicit approval flag and an atomic final move. Replay-cache
  database, WAL, shared-memory, and rollback-journal paths are forbidden output targets.

## Explicit non-goals and residual risks

- Optical traffic leaks timing, frame count, selected profiles, and padded container size.
- Padding reduces size leakage but does not eliminate it.
- Hiding the public sender key identifier does not make an Ed25519 signature unlinkable.
  An observer with candidate public keys can trial-verify the public signature. Fully
  confidential sender authentication requires a future wire revision that encrypts
  the authentication record.
- The feedback channel is advisory, not authenticated in revision 0.2. Spoofing can
  reduce availability or performance but cannot decrypt or authenticate a file.
- Camera/display compromise, endpoint malware, screen recording before encryption,
  and plaintext capture after decryption are outside the optical protocol.
- File content is never automatically safe merely because its bytes authenticate.
  The application must keep macros, scripts, wallet actions, AI actions, and imports
  disabled until the user deliberately invokes them.
- The custom XF1 code provides erasure recovery, not adversarial integrity and not
  RFC 6330 interoperability or performance guarantees.

## Implementation limits

- Default plaintext and encrypted-object resource limit: 64 MiB.
- Maximum manifest: 64 KiB; maximum chunks: 4,096; decompression ratio: 100:1.
- Encoded image inputs are limited to 32 MiB, 8,192 pixels per side, and
  33,554,432 total pixels. PNG/JPEG dimensions are parsed before OpenCV decoding
  and decoded arrays are checked again; stream and receiver-request images are PNG-only.
- Secure-container construction/opening currently materializes bounded objects in
  memory. A later large-object profile should spool authenticated chunks to bounded
  temporary storage.
- Only the C4-R optical renderer/decoder is implemented. C8-F and BW-D identifiers
  are reserved for future negotiated profiles.
- On systems where native `cryptography` modules are blocked by application-control
  policy, secure commands are unavailable. Do not substitute home-grown crypto;
  correct the operating-system/deployment policy and rerun `dmoft doctor`.

## Deployment guidance

Protect receiver private-key PEMs and password files with OS access controls. Use a
fresh short-lived request for each transfer. Retain request CBOR and its matching
private key until authentication completes, then follow the application's key and
replay-record retention policy. Treat `--overwrite` as a deliberate destructive
choice. Require trusted sender authentication for workflows where receiver binding
alone is insufficient. The CLI stores its replay database in private per-user state by
default; use `--replay-database` only when the chosen persistent location has equivalent
access controls.
