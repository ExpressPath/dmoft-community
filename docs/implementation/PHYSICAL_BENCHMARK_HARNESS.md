# Physical benchmark harness implementation

Algorithm and experimental-design choices live in
`docs/design/PHYSICAL_BENCHMARK_MATRIX.md`.

- `DeviceDescriptor` records concrete sender/receiver hardware.
- `PhysicalCondition` is a bounded, serializable environmental point.
- `PhysicalBenchmarkPlan.build()` produces deterministic case IDs.
- `PhysicalCaptureAdapter` is the platform instrumentation boundary.
- `ObservationLedger` accepts only known cases and rejects duplicates.
- `summarize_observations()` computes authenticated throughput and the safety gate.

The Community repository deliberately does not automate camera permission or
device control. Pro or external laboratory adapters may implement the capture
interface and submit only metrics to this harness.
