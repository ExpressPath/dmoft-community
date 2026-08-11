# `adaptive-plan` measurement input

`dmoft adaptive-plan` evaluates the fixed candidate registry against bounded,
candidate-specific camera measurements. It emits a decision report. It never
activates an experimental wire profile or mutates a transfer.

Run it with:

```console
dmoft adaptive-plan measurements.json
```

The input is UTF-8 JSON with this shape:

```json
{
  "payload": {
    "kind": "slh-dsa-signature",
    "byte_count": 49856
  },
  "constraints": {
    "now_unix": 1786406400,
    "confidence_z": 1.96,
    "maximum_measurement_age_seconds": 604800,
    "allow_control_colors_in_payload": false
  },
  "measurements": [
    {
      "candidate_id": "DMOFT-C4-R1",
      "channel_context_id": "sha256:opaque-device-and-environment-id",
      "calibration_revision": 7,
      "frame_trials": 1000,
      "accepted_frames": 985,
      "symbol_trials": 100000,
      "erased_symbols": 220,
      "measured_fps": 11.7,
      "projected_pixels_per_cell": 8.2,
      "blur_sigma": 0.45,
      "measured_at_unix": 1786400000,
      "expires_at_unix": 1786486400,
      "observations": [
        {
          "label": "red",
          "mean_rgb": [205.1, 48.2, 52.3],
          "covariance_rgb": [
            [28.0, 1.2, 0.5],
            [1.2, 31.0, 0.8],
            [0.5, 0.8, 25.0]
          ],
          "sample_count": 250
        }
      ]
    }
  ]
}
```

The abbreviated example shows one color observation for readability. A real
entry must include every palette label used by that candidate. The released
`DMOFT-C4-R1` labels are `red`, `green`, `blue`, and `yellow`.

Candidate identifiers in the initial registry are:

- `DMOFT-C4-R1`: released square C4 compatibility baseline;
- `PRISM-C6-RSQ0`: six-state rounded-square research candidate;
- `PRISM-C6-HX0`: six-state hexagonal-lattice research candidate;
- `PRISM-C8-C0`: eight-state circular-core research candidate;
- `DMOFT-BW-D0`: monochrome fallback candidate.

Black and white stay reserved for the monochrome control plane unless
`allow_control_colors_in_payload` is explicitly true. Research candidates may
win the measured score while `wire_activation_allowed` remains false. That is
intentional: all activation gates and negotiated wire identifiers are still
required.
