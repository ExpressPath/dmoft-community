# Adaptive PrismGlyph planner implementation

The design decision and the executable state are deliberately separate:

- `docs/design/ADAPTIVE_PRISMGLYPH_V0.3.md` defines the optimization problem,
  protocol invariants, and activation gates.
- This document describes what the Community package currently executes and
  where a future wire revision must connect it.

## Current boundary

Revision 0.2 C4 rendering and reading are unchanged. The adaptive modules are a
research decision layer and deterministic codec primitives. A result may say
that C6 is the best measured candidate while also returning
`wire_activation_allowed: false`.

That separation prevents an optimizer result from silently creating a frame
that released decoders cannot interpret.

## Executable module map

### `dmoft.optical.radix`

`RadixBlockProfile` supports 2..16 states with 1..64-byte containment blocks.
`encode_bytes_to_radix_symbols` converts each byte block to a fixed-length,
most-significant-first base-M field. `decode_radix_symbols_to_bytes` rejects:

- digits outside the declared radix;
- truncated or extra digits;
- non-canonical values outside the byte block range.

`erased_radix_symbols_to_byte_positions` maps any uncertain digit to its whole
bounded byte block. The inner erasure-aware FEC therefore sees a contained
region instead of silent cross-object corruption.

### `dmoft.optical.masking`

The mask family contains 16 fixed integer functions. Application and removal
are modular addition and subtraction, so every mask works for non-power-of-two
radices. `select_symbol_mask` evaluates every allowed mask with:

- observed-palette spatial confusion;
- transition confusion against the previous displayed frame;
- same-state runs;
- frame luminance imbalance.

The lowest `(score, mask_id)` wins, giving a stable tie break. The mask ID is
not guessed by the reader; a future protected header must carry it.

### `dmoft.adaptive`

The planner accepts:

- a bounded `PayloadDescriptor`;
- a fixed registry of optical candidates;
- fresh per-candidate `ChannelMeasurement` values sharing one opaque channel
  context identifier;
- optional activation-gate evidence.

It computes pooled Mahalanobis palette separation, Wilson confidence bounds for
frame acceptance and symbol erasure, radix packing efficiency, protected frame
capacity, authenticated-throughput lower bound, and estimated capture time.
Payload kind changes compression policy, scheduling, priority-region share,
failure target, and minimum outer repair overhead.

The winner maximizes the conservative authenticated-throughput density. Missing,
expired, geometrically undersampled, poorly separated, or statistically unsafe
candidates receive a zero score and explicit rejection reasons.

## Generation integration sequence

A future negotiated v0.3 generator must connect the primitives in this exact
order:

```text
authenticated/encrypted protected bytes
  -> outer systematic/repair symbols
  -> inner frame FEC bytes
  -> bounded base-M symbols
  -> spatial interleaving / reliability placement
  -> selected reversible mask
  -> calibrated glyph renderer
```

The protected header must identify radix profile, byte-block size, mask ID,
geometry, palette, calibration revision, and profile epoch. None of those values
may be inferred from payload colors.

## Reading integration sequence

A future v0.3 reader reverses the process:

```text
monochrome anchor/header decode
  -> bounded profile lookup
  -> global and local palette measurement
  -> confidence-aware glyph classification
  -> mask removal
  -> base-M canonical decode and block erasures
  -> inner FEC
  -> outer FEC reconstruction
  -> cryptographic authentication and safe output
```

The reader discards an invalid robust header before allocating adaptive decoder
state. It never converts a low-confidence color to a forced hard symbol merely
to keep a frame.

## Decision report command

```console
dmoft adaptive-plan measurements.json
```

The JSON schema is documented in `docs/design/ADAPTIVE_PLAN_INPUT.md`. Reports
use `null` when capture time cannot be estimated; they do not emit non-standard
JSON infinities.

## Determinism and compatibility

`docs/test-vectors/adaptive-v0.3.json` freezes one C6 radix vector, one modular
mask vector, and one mask-selection vector. Tests also cover every mask at
radices 2, 4, 6, 8, 12, and 16, arbitrary-radix round trips, canonical rejection,
measurement expiry, statistical gates, channel-context isolation, and the CLI.

Before wire activation, a second implementation must reproduce the vectors and
the complete physical benchmark matrix must show an authenticated-throughput
improvement over `DMOFT-C4-R1`.
