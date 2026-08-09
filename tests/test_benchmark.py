from dmoft.benchmark import SyntheticChannel, run_benchmark_matrix, run_synthetic_benchmark


def test_benchmark_counts_only_authenticated_bytes() -> None:
    data = b"encrypted object" * 30
    result = run_synthetic_benchmark(
        data,
        session_id=bytes(range(16)),
        authenticator=lambda recovered: recovered == data,
        pixels_per_module=8,
    )

    assert result.authentication_succeeded
    assert result.authenticated_bytes == len(data)
    assert result.accepted_frames == 1
    assert result.authenticated_throughput_bytes_per_second > 0


def test_failed_authentication_has_zero_effective_throughput() -> None:
    result = run_synthetic_benchmark(
        b"ciphertext",
        session_id=bytes(16),
        authenticator=lambda _: False,
        pixels_per_module=8,
    )

    assert result.authenticated_bytes == 0
    assert result.authenticated_throughput_bytes_per_second == 0


def test_benchmark_matrix_models_drops_and_rotation() -> None:
    data = bytes(12_000)
    channels = [
        SyntheticChannel(name="baseline"),
        SyntheticChannel(name="drops", drop_every_nth_frame=2, rotation_quarter_turns=1),
    ]

    results = run_benchmark_matrix(
        data,
        session_id=bytes(range(16)),
        authenticator=lambda recovered: recovered == data,
        channels=channels,
        pixels_per_module=8,
        maximum_frames=30,
    )

    assert [result.channel for result in results] == ["baseline", "drops"]
    assert results[1].dropped_frames > 0
    assert results[1].authentication_succeeded
