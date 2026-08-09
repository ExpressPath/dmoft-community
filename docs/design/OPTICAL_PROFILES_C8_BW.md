# C8-F and BW-D optical modulation design

Status: experimental modulation profiles. C4-R remains the default until the
physical benchmark gate is satisfied.

This file defines algorithm choices. Executable structure is described in
`docs/implementation/OPTICAL_PROFILE_REGISTRY.md`.

## Invariant control layer

All profiles retain the existing quiet zone, three monochrome finders, timing
markers, perspective normalization, and RS-protected monochrome frame header.
The header is decoded before any payload color decision and selects one of the
registered modulation profiles.

## Profile table

| Profile | States | Bits/cell | Tile pilots | Guard | Purpose |
| --- | ---: | ---: | ---: | --- | --- |
| C4-R | 4 | 2 | 4 | white | default cross-device profile |
| C8-F | 8 | 3 | 8 | light neutral | controlled, high-separation channel |
| BW-D | 2 | 1 | 2 | mid-gray | color-impaired fallback |

The RGB values are display-side reference stimuli, never camera-side constants.
The receiver estimates per-frame means and covariance matrices from the global
strip, then shifts each tile model using its pilots. Low Mahalanobis distance
margin remains an erasure.

## Non-byte-aligned C8 mapping

C8-F maps the encrypted, inner-FEC-protected byte stream MSB-first into 3-bit
symbols. The final cell is zero padded only after the protected byte length is
known. Decoding stops at that exact byte length.

An erased 3-bit cell can overlap one or two bytes. The decoder therefore maps
the erased bit interval `[3i, 3i+2]` to every intersecting byte before
Reed-Solomon decoding; integer division by a fixed symbols-per-byte value is not
valid for C8-F.

## Local pilots

C4-R and BW-D carry one local pilot for every state. The experimental C8-F tile
uses all four corners and four edge midpoints so all eight states are observed
locally. This costs capacity but prevents the first implementation from
inventing unobserved local color centroids.

## Activation and fallback

C8-F may be selected only after calibration demonstrates the required palette
separation and authenticated throughput exceeds C4-R for the same device pair.
Feedback transitions are monotonic within a transfer:

```text
C8-F -> C4-R -> BW-D
```

An upgrade requires a new calibration revision and sender/receiver agreement;
the decoder never guesses a profile from payload colors. BW-D is a modulation
fallback, not a claim of QR-code compatibility.
