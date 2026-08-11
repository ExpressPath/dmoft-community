# Adaptive PrismGlyph optical planner — design delta v0.3

Status: executable research profile. It selects and explains candidate optical
parameters, but it does not change the frozen revision 0.2 wire format or make
an experimental profile a production default.

Executable behavior is documented separately in
`docs/implementation/ADAPTIVE_PRISMGLYPH_PLANNER.md`.

## Product boundary

DMOFT remains the secure object, session, FEC, reconstruction, and safe-output
protocol. `PrismGlyph` is the name of its adaptive optical modulation research
layer. It may choose how protected bytes are represented on a display, but it
may not reinterpret authenticated bytes, weaken receiver binding, treat CRC as
authentication, or bypass resource limits.

The invariant stack is:

```text
application object policy
  -> compression/encryption/signature binding
  -> outer erasure symbols
  -> inner frame FEC
  -> PrismGlyph symbol mapping + reversible mask
  -> monochrome control plane + adaptive payload plane
```

Existing `DMOFT-C4-R1` encoders and decoders remain byte-for-byte compatible.
An adaptive decision becomes wire-active only after a future negotiated header
revision assigns identifiers for its geometry, radix, mask, and palette.

## Optimization problem

The planner selects

```text
theta = (
  palette,
  radix,
  glyph shape,
  lattice,
  cell pitch,
  colored-core ratio,
  mask family,
  frame rate,
  inner redundancy,
  outer repair overhead,
  application policy
)
```

to maximize conservative useful throughput density:

```text
score(theta) =
  lower_bound_accepted_frame_rate(theta)
  * protected_payload_bytes_per_frame(theta)
  / (1 + outer_repair_overhead(theta))
  / displayed_area(theta)
```

subject to:

```text
estimated_frame_rejection <= configured_limit
estimated_symbol_erasure <= configured_limit
minimum_observed_palette_separation >= configured_limit
minimum_projected_cell_pitch >= configured_limit
P(reconstruction failure) <= application target
```

The planner deliberately uses the lower confidence bound of measured frame
acceptance, not its mean. An unmeasured candidate is never described as faster;
it remains `research-only`.

## Inputs

### Payload descriptor

The payload descriptor is public planning metadata supplied before optical
encoding. It contains a bounded application kind and byte count, not a filename,
path, plaintext digest, document title, or instruction.

| Kind | Compression | Priority | Outer schedule |
| --- | --- | --- | --- |
| `SLH_DSA_SIGNATURE` | never | every signature byte equal; compact header strongest | systematic first, then startless repair |
| `AI_CONTEXT` | structural compression allowed | authenticated manifest and index before bulk chunks | priority systematic tiers, then repair |
| `IDENTITY_CREDENTIAL` | profile-defined | trust chain and signature strongest | conservative systematic + repair |
| `SECURE_FILE` | inspect before encryption | encrypted manifest before encrypted chunks | normal systematic + repair |
| `GENERIC` | caller policy | uniform | normal systematic + repair |

The planner never assigns low protection to bytes that are needed for
cryptographic verification. Priority affects scheduling and spatial placement,
not whether authentication is required.

### Channel measurement

A channel measurement belongs to one sender display, receiver camera, geometry,
distance/angle band, brightness band, and calibration revision. It includes:

- observed RGB means and covariance matrices for every candidate color;
- sample counts and minimum pairwise camera-space separation;
- accepted-frame and erasure rates with trial counts;
- measured frame rates rather than requested display rates;
- blur estimate and projected pixels per glyph;
- optional normalized tile-quality values;
- the previous accepted frame's symbol field for temporal scoring.

Candidate measurements may be compared only when their opaque
`channel_context_id` identifies the same display/camera/environment band. The
previous-frame field supplied to mask scoring is the displayed (already masked)
symbol field, not the protected source field.

Measurements expire. They are never shared silently between unrelated device
pairs or calibration revisions.

## Palette and arbitrary-radix mapping

The candidate set may include black, white, saturated primaries, and secondary
colors. Black and white remain reserved for the control plane by default. They
may enter the payload palette only when the benchmark explicitly measures them
as data states without reducing finder/header reliability.

For observed color distributions `i` and `j`, the planner uses a pooled
Mahalanobis separation:

```text
d(i,j)^2 = (mu_i - mu_j)^T ((Sigma_i + Sigma_j)/2 + lambda I)^-1 (mu_i - mu_j)
```

Palette selection maximizes the weakest pair, then the harmonic mean of all
pairs. This prevents one dangerously similar pair from being hidden by several
easy pairs.

Palette size is not restricted to powers of two. A bounded block radix mapper
converts protected bytes into fixed-length base-M digits:

```text
digits(block_bytes, M) = ceil(log_M(256^block_bytes))
```

The decoder knows the protected byte length from the robust header. It rejects
non-canonical digit blocks whose integer value is outside the byte block range.
An erased radix digit marks its complete bounded byte block as erased before
inner FEC. This contains error propagation.

## Reversible spatial and temporal masking

Protected symbols are not placed directly. For mask identifier `k`, coordinate
`(x,y)`, and frame epoch `t`:

```text
display_symbol = (source_symbol + delta(k,x,y,t)) mod M
source_symbol  = (display_symbol - delta(k,x,y,t)) mod M
```

The sender evaluates a small fixed mask family and minimizes:

```text
J =
  w_space * sum(spatial neighbor confusion penalty)
  + w_time * sum(previous-frame transition penalty)
  + w_run * same-state run penalty
  + w_luma * local luminance imbalance
```

The distance term uses the measured camera palette, never fixed display RGB.
Mask selection is deterministic for the same symbols, geometry, measured
palette, previous frame, and epoch. The mask identifier is protected control
metadata; a decoder never guesses it from colors.

## Glyph geometry

The research registry may score square, rounded-square, circle, and hexagon
cores on square or hexagonal lattices. Geometry is selected only from physical
measurements. Packing density alone is insufficient because camera demosaicing,
display subpixels, resampling, blur, and perspective can reverse the theoretical
ordering.

Every glyph candidate declares:

- cell pitch and minimum projected camera pixels;
- colored-core ratio and neutral guard mode;
- lattice and neighbor graph;
- calibration/pilot cost;
- finder, timing, alignment, and quiet-zone cost;
- observed frame acceptance and erasure rates.

The initial guard search is bounded to `0.65..0.82` core ratio. `0.75` remains
the compatibility default.

## Spatial reliability and importance

Tile quality is estimated from pilots, local contrast, glare, and geometric
residual. The mapper sorts payload slots by reliability. High-priority protected
bytes are interleaved into high-reliability slots; consecutive bytes are still
spread across tiles so a local obstruction becomes distributed erasures.

This step operates on already protected byte classes. It must not expose
plaintext structure in a public header or allow an attacker to omit a
low-priority class and still trigger automatic application behavior.

## Startless dynamic stream

The receiver has no `WAIT_FOR_FRAME_ZERO` state. Every frame carries a protected,
self-describing header with session, object length, outer-FEC parameters, source
block, symbol identifier, profile identifiers, calibration revision, and frame
integrity metadata. Any validated frame can create a bounded candidate session.

Systematic symbols are scheduled first for minimum latency. Repair symbols then
continue without a fixed end. Metadata needed to interpret a repair symbol is
present in that frame or derived from its protected profile identifiers. Frame
order is useful for replay/duplicate accounting but not required for outer-FEC
reconstruction.

Profile changes are epoch transitions:

```text
C8/C6 candidate -> C4-R -> BW-D
```

Fallback is monotonic inside an epoch. An upgrade requires a new calibration
revision and explicit sender/receiver agreement. Old and new epoch symbols are
never combined unless their protected headers declare the same outer object and
compatible symbol parameters.

## Activation gates

A candidate remains research-only until all applicable gates pass:

1. deterministic radix and mask vectors on every supported runtime;
2. no undetected corruption in fault-injection tests;
3. robust-header compatibility and profile downgrade tests;
4. physical benchmark coverage across the required device/condition matrix;
5. authenticated reconstructed bytes/second exceeds the current default at its
   configured lower confidence bound;
6. memory, CPU, and battery limits pass on supported receivers;
7. independent wire implementation and security review.

The optimizer's output is an auditable decision report, not a promise that an
experimental candidate is production-safe.

## Executable modules

- `dmoft.optical.radix`: bounded arbitrary-base byte/symbol conversion.
- `dmoft.optical.masking`: reversible modular masks and measured-distance score.
- `dmoft.adaptive.models`: payload, channel, candidate, and decision contracts.
- `dmoft.adaptive.planner`: constraint filtering, scoring, and decision report.
- `dmoft adaptive-plan`: JSON decision report for benchmark and integration use.
