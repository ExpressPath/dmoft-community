# Optical profile registry implementation

This file describes code structure only. See
`docs/design/OPTICAL_PROFILES_C8_BW.md` for algorithm decisions.

- `dmoft.protocol.profiles` owns the immutable C4-R, C8-F, and BW-D definitions.
- `optical_profile_for_code()` is the only wire-ID-to-profile resolver.
- `StaticFrameLayout` calculates data-cell and encoded-byte capacity from an
  explicit pilot pattern and bit width.
- `transport_frame` resolves the profile after decoding the monochrome header,
  then passes it to rendering, calibration, local correction, packing, and
  erasure mapping.
- The legacy static laboratory frame intentionally remains C4-R-only because
  its small header does not carry a color-profile identifier.

Synthetic round trips establish implementation correctness. Promotion of C8-F
or BW-D to a default requires physical observations from the benchmark harness.
