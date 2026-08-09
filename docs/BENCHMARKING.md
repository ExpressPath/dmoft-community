# Benchmarking DMOFT

The primary metric is authenticated reconstructed bytes divided by total capture
time. A decoded object that fails receiver-bound cryptographic authentication
contributes zero bytes.

## Synthetic harness

`dmoft.benchmark` can apply brightness changes, Gaussian noise, blur, downscaling,
rotation, and deterministic frame drops. It records capture-time throughput,
processing time, accepted/rejected/dropped frames, independent outer symbols,
inner corrections, color erasures, and outer overhead.

```powershell
dmoft benchmark-transport transfer.dmoft --noise 4 --blur 0.8 --drop-every 5
```

The CLI benchmark uses sender-known byte equality as a laboratory oracle and says
so in its JSON. It is not a substitute for receiver-bound container authentication.
Application benchmarks should pass an authenticator that opens the secure container.

## Required physical record

For every capture, record:

- sender device/display model, OS, resolution, panel type, scaling, brightness;
- receiver device/camera model, OS, lens, focus/exposure behavior;
- distance, angle, ambient lighting, reflection/glare, and handheld or fixed mount;
- geometry/color/FEC profiles, pixels per module, FPS, object and padding class;
- total capture time, authenticated bytes, reconstruction time;
- accepted-frame ratio, symbol error and erasure rates, frame rejection/loss;
- transmitted and independent symbols, outer overhead, CPU, memory, and battery;
- false detections and any undetected corruption.

The minimum device matrix is iPhone/iPhone, Android/Android, both cross-platform
directions, laptop-to-phone, phone-to-webcam, OLED/LCD, and high/low-resolution
screens. Test 15–150 cm, 0–45 degrees, bright/dim light, reflections, motion,
screen brightness levels, and camera exposure behavior.

`dmoft.physical_benchmark` provides the immutable plan, observation ledger,
capture-adapter boundary, deterministic case identifiers, and safety summary.
It stores metrics only; Pro or laboratory adapters own camera access.

Keep hardware artifacts and machine-readable results under `artifacts/`. Never
select a denser palette from raw capacity alone; compare authenticated throughput
and tail completion latency. For XF1, measure at least 20%, 40%, 60%, and 100%
repair overhead because 20% is an initial target, not a recovery guarantee.
