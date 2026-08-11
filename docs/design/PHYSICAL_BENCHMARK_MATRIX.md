# Physical benchmark matrix design

Status: executable measurement contract; physical observations are still
required from real devices.

The implementation structure is documented in
`docs/implementation/PHYSICAL_BENCHMARK_HARNESS.md`.

## Primary metric and hard gate

```text
authenticated throughput = authenticated reconstructed bytes / capture seconds
```

Failed authentication contributes zero bytes. Any undetected corruption is a
hard safety-gate failure regardless of throughput.

## Matrix construction

A full Cartesian product of every environmental axis creates thousands of
nearly redundant captures per device pair. The default plan therefore uses a
one-factor-at-a-time design around this baseline:

- 30 cm distance;
- 0 degree angle;
- bright indoor light;
- no direct reflection;
- fixed mount;
- 75 percent display brightness;
- automatic exposure.

The plan then sweeps each required value independently:

- distance: 15, 30, 60, 100, and 150 cm;
- angle: 0, 15, 30, and 45 degrees;
- bright and dim lighting;
- no reflection and direct reflection;
- fixed and handheld motion;
- 25, 50, 75, and 100 percent display brightness;
- automatic and locked exposure.

An optional full-factorial builder may be added for certification campaigns,
but it must be explicitly selected and budgeted.

## Required device directions

Every release candidate must include named real devices covering:

- iPhone to iPhone;
- Android to Android;
- iPhone to Android;
- Android to iPhone;
- laptop display to phone camera;
- phone display to laptop webcam;
- OLED and LCD senders;
- high- and low-resolution displays.

The plan stores concrete device IDs and does not infer that one result applies
to another hardware model.

## Recorded values

Each observation binds to one immutable case ID and records frame counts,
symbol errors, erasures, outer overhead, CPU, memory, battery delta, false
detections, authentication result, and corruption result. Result files contain
no captured frames or transferred plaintext.

## Profile promotion rule

C8-F is promotable for a device pair only when its median authenticated
throughput exceeds C4-R while its authentication success and safety gates are
no worse. BW-D is evaluated as a reliability fallback, not on raw capacity.
