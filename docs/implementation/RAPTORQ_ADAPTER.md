# RaptorQ adapter implementation skeleton

This document describes executable structure only. Algorithm decisions and
normative constraints live in `docs/design/RAPTORQ_RFC6330_PROFILE.md`.

## Code boundaries

- `dmoft.fec.raptorq.RaptorQProfile`: constrained DMOFT parameters.
- `dmoft.fec.raptorq.RaptorQObjectTransmissionInformation`: derives and
  serializes common and scheme-specific OTI.
- `dmoft.fec.raptorq.RaptorQBackend`: dependency-injection SPI for a reviewed
  RFC 6330 library.
- `RaptorQEncoderAdapter`: validates systematic and repair symbols returned by
  the backend.
- `RaptorQDecoderAdapter`: enforces duplicate, size, ESI, and processed-symbol
  limits before calling the backend.

No backend is imported by package name automatically. This prevents an
unexpected optional dependency from silently changing the wire algorithm.

## Integration sequence

1. Receiver and sender negotiate outer-FEC identifier `2`.
2. Sender derives OTI from the encrypted-container length and selected symbol
   size.
3. The caller injects the same reviewed backend implementation on both sides.
4. Systematic symbols are transmitted first; repair ESIs follow `K`.
5. The decoder returns only the encrypted container. Existing authenticated
   container processing remains the sole authority for file output.

## Deliberately incomplete production work

The repository does not bundle the RFC's pre-code tables or a native codec.
Adding one is a separate, reviewable dependency decision and must satisfy the
activation gates in the design document.
