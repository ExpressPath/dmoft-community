from __future__ import annotations

import random
import zlib
from dataclasses import replace

import numpy as np
import pytest

from dmoft.errors import FountainDecodeError, FrameHeaderError
from dmoft.fec import FountainProfile
from dmoft.optical.transport_header import TransportFrameHeader
from dmoft.protocol import (
    DEFAULT_RESOURCE_LIMITS,
    DMOFT_C8_F,
    ColorProfileCode,
    CompletionStatus,
    FrameType,
    ReceiverFeedback,
    TransferMode,
)
from dmoft.transfer import (
    DynamicTransferGenerator,
    DynamicTransferReceiver,
    DynamicTransferSessionManager,
    TransferPacket,
)

SESSION_ID = bytes.fromhex("102132435465768798a9bacbdcedfe0f")
OTHER_SESSION_ID = bytes.fromhex("ffeeddccbbaa99887766554433221100")


def _packet(
    generator: DynamicTransferGenerator,
    *,
    frame_type: FrameType,
    sequence_number: int,
    source_block_number: int,
    first_esi: int,
    count: int,
    payload: bytes | None = None,
    transfer_mode: TransferMode | None = None,
) -> TransferPacket:
    if payload is None:
        payload = bytes(count * generator.encoder.profile.symbol_size)
    header = TransportFrameHeader.for_payload(
        payload,
        frame_type=frame_type,
        transfer_mode=generator.transfer_mode if transfer_mode is None else transfer_mode,
        session_id=generator.session_id,
        frame_sequence_number=sequence_number,
        source_block_number=source_block_number,
        encoding_symbol_identifier=first_esi,
        payload_symbol_count=count,
        symbol_size=generator.encoder.profile.symbol_size,
        source_block_count=generator.encoder.source_block_count,
        object_length=generator.encoder.object_length,
    )
    return TransferPacket(header, payload)


def _feedback(
    generator: DynamicTransferGenerator,
    *,
    recovered: tuple[bool, ...],
    requested: tuple[int, ...] = (),
    accepted_symbol_count: int | None = None,
    completion_status: CompletionStatus = CompletionStatus.RECEIVING,
) -> ReceiverFeedback:
    if accepted_symbol_count is None:
        accepted_symbol_count = sum(
            generator.encoder.source_symbol_count(block)
            for block, is_recovered in enumerate(recovered)
            if is_recovered
        )
    return ReceiverFeedback(
        session_id=generator.session_id,
        recovered_source_blocks=recovered,
        accepted_symbol_count=accepted_symbol_count,
        symbol_error_rate=0,
        frame_loss_rate=0,
        geometric_confidence=1,
        recommended_color_profile=ColorProfileCode.C4_R,
        recommended_frame_rate=10,
        recommended_cell_size=8,
        requested_repair_blocks=requested,
        completion_status=completion_status,
    )


def test_generator_sequences_base_systematic_and_repair_without_crossing_k() -> None:
    data = bytes((index * 23) & 0xFF for index in range(17 * 512))
    generator = DynamicTransferGenerator(data, session_id=SESSION_ID)

    assert generator.initial_packet_count == 3
    packets = [generator.next_packet() for _ in range(3)]
    assert [packet.header.frame_type for packet in packets] == [
        FrameType.BASE,
        FrameType.SYSTEMATIC,
        FrameType.REPAIR,
    ]
    assert [packet.header.frame_sequence_number for packet in packets] == [0, 1, 2]
    assert (
        packets[0].header.encoding_symbol_identifier,
        packets[0].header.payload_symbol_count,
    ) == (0, 16)
    assert (
        packets[1].header.encoding_symbol_identifier,
        packets[1].header.payload_symbol_count,
    ) == (16, 1)
    assert (
        packets[2].header.encoding_symbol_identifier,
        packets[2].header.payload_symbol_count,
    ) == (17, 4)

    source_count = generator.encoder.source_symbol_count(0)
    for packet in packets:
        first = packet.header.encoding_symbol_identifier
        final = first + packet.header.payload_symbol_count - 1
        assert final <= 0xFFFFFFFF
        assert final < source_count or first >= source_count


def test_balanced_1025_symbol_transfer_reconstructs_out_of_order() -> None:
    profile = FountainProfile(symbol_size=64)
    data = bytes((index * 19) & 0xFF for index in range(1024 * 64 + 1))
    generator = DynamicTransferGenerator(data, session_id=SESSION_ID, profile=profile)
    receiver = DynamicTransferReceiver(expected_session_id=SESSION_ID, profile=profile)

    assert generator.encoder.source_block_count == 2
    assert [generator.encoder.source_symbol_count(block) for block in range(2)] == [513, 512]

    systematic_packets = []
    while True:
        packet = generator.next_packet()
        if packet.header.frame_type == FrameType.REPAIR:
            break
        source_count = generator.encoder.source_symbol_count(packet.header.source_block_number)
        final_esi = (
            packet.header.encoding_symbol_identifier + packet.header.payload_symbol_count - 1
        )
        assert final_esi < source_count
        systematic_packets.append(packet)

    random.Random(11).shuffle(systematic_packets)
    for packet in systematic_packets:
        receiver.add_packet(packet)

    assert receiver.can_recover_object
    assert receiver.reconstruct() == data


def test_repair_stream_recovers_when_base_and_systematic_frames_are_lost() -> None:
    data = bytes((index * 31) & 0xFF for index in range(80_000))
    generator = DynamicTransferGenerator(data, session_id=SESSION_ID)
    receiver = DynamicTransferReceiver()

    for _ in range(300):
        packet = generator.next_packet()
        if packet.header.frame_type == FrameType.BASE:
            continue
        if (
            packet.header.frame_type == FrameType.SYSTEMATIC
            and packet.header.frame_sequence_number % 3 == 0
        ):
            continue
        receiver.add_packet(packet)
        if receiver.can_recover_object:
            break

    assert receiver.can_recover_object
    assert receiver.reconstruct() == data


def test_small_transfer_round_trips_through_optical_image() -> None:
    data = b"encrypted-container-placeholder" * 25
    generator = DynamicTransferGenerator(data, session_id=SESSION_ID)
    packet = generator.next_packet()
    receiver = DynamicTransferReceiver(expected_session_id=SESSION_ID)

    progress = receiver.process_image(packet.render(pixels_per_module=8))

    assert packet.header.transfer_mode == TransferMode.STATIC
    assert progress.object_recoverable
    assert receiver.reconstruct() == data


def test_generator_binds_selected_optical_profile_into_header() -> None:
    generator = DynamicTransferGenerator(
        b"profile-bound encrypted container",
        session_id=SESSION_ID,
        optical_profile=DMOFT_C8_F,
    )

    packet = generator.next_packet()

    assert packet.header.color_profile is ColorProfileCode.C8_F
    receiver = DynamicTransferReceiver(expected_session_id=SESSION_ID)
    receiver.add_packet(packet)
    assert receiver.reconstruct() == b"profile-bound encrypted container"


def test_session_manager_is_not_pinned_by_first_foreign_session() -> None:
    foreign = DynamicTransferGenerator(bytes(20_000), session_id=OTHER_SESSION_ID)
    intended_data = b"intended encrypted container"
    intended = DynamicTransferGenerator(intended_data, session_id=SESSION_ID)
    manager = DynamicTransferSessionManager()

    manager.add_packet(foreign.next_packet())
    progress = manager.add_packet(intended.next_packet())

    assert manager.active_session_count == 2
    assert progress.object_recoverable
    assert manager.session_id == SESSION_ID
    assert manager.reconstruct() == intended_data


def test_session_manager_fails_closed_when_active_session_limit_is_full() -> None:
    limits = replace(DEFAULT_RESOURCE_LIMITS, maximum_active_sessions=1)
    manager = DynamicTransferSessionManager(limits=limits)
    foreign = DynamicTransferGenerator(bytes(20_000), session_id=OTHER_SESSION_ID)
    intended = DynamicTransferGenerator(b"intended", session_id=SESSION_ID)

    manager.add_packet(foreign.next_packet())
    with pytest.raises(FountainDecodeError, match="active optical-session limit"):
        manager.add_packet(intended.next_packet())


def test_session_manager_threads_custom_image_limits() -> None:
    limits = replace(DEFAULT_RESOURCE_LIMITS, maximum_image_pixels=64)
    manager = DynamicTransferSessionManager(limits=limits)

    with pytest.raises(ValueError, match="64 pixels"):
        manager.process_image(np.zeros((9, 9, 3), dtype=np.uint8))
    assert manager.active_session_count == 0


def test_generator_rejects_oversized_static_mode() -> None:
    with pytest.raises(ValueError, match="static transfer mode"):
        DynamicTransferGenerator(
            bytes(17 * 512),
            session_id=SESSION_ID,
            transfer_mode=TransferMode.STATIC,
        )


def test_receiver_deduplicates_and_rejects_conflicting_sequence_reuse() -> None:
    generator = DynamicTransferGenerator(bytes(20_000), session_id=SESSION_ID)
    receiver = DynamicTransferReceiver()
    first = generator.next_packet()
    first_progress = receiver.add_packet(first)
    duplicate_progress = receiver.add_packet(first)

    assert duplicate_progress.duplicate_frame
    assert duplicate_progress.accepted_source_symbols == first_progress.accepted_source_symbols

    changed_payload = bytes([first.payload[0] ^ 1]) + first.payload[1:]
    conflicting = _packet(
        generator,
        frame_type=first.header.frame_type,
        sequence_number=first.header.frame_sequence_number,
        source_block_number=first.header.source_block_number,
        first_esi=first.header.encoding_symbol_identifier,
        count=first.header.payload_symbol_count,
        payload=changed_payload,
    )
    with pytest.raises(FountainDecodeError, match="reused with different data"):
        receiver.add_packet(conflicting)


def test_receiver_retains_sequence_hashes_and_fails_closed_at_limit() -> None:
    generator = DynamicTransferGenerator(bytes(20_000), session_id=SESSION_ID)
    limits = replace(DEFAULT_RESOURCE_LIMITS, maximum_frame_sequences_per_session=1)
    receiver = DynamicTransferReceiver(limits=limits)
    first = generator.next_packet()
    second = generator.next_packet()

    receiver.add_packet(first)
    assert receiver.add_packet(first).duplicate_frame
    with pytest.raises(FountainDecodeError, match="frame-sequence limit"):
        receiver.add_packet(second)

    changed_payload = bytes([first.payload[0] ^ 1]) + first.payload[1:]
    conflicting = _packet(
        generator,
        frame_type=first.header.frame_type,
        sequence_number=first.header.frame_sequence_number,
        source_block_number=first.header.source_block_number,
        first_esi=first.header.encoding_symbol_identifier,
        count=first.header.payload_symbol_count,
        payload=changed_payload,
    )
    with pytest.raises(FountainDecodeError, match="reused with different data"):
        receiver.add_packet(conflicting)


def test_receiver_rejects_metadata_change() -> None:
    generator = DynamicTransferGenerator(bytes(20_000), session_id=SESSION_ID)
    receiver = DynamicTransferReceiver()
    receiver.add_packet(generator.next_packet())
    second = generator.next_packet()
    changed_header = replace(second.header, object_length=second.header.object_length + 1)

    with pytest.raises(FountainDecodeError, match="metadata changed"):
        receiver.add_packet(TransferPacket(changed_header, second.payload))


def test_receiver_converts_resource_limit_rejection_to_transfer_error() -> None:
    generator = DynamicTransferGenerator(bytes(2048), session_id=SESSION_ID)
    limits = replace(DEFAULT_RESOURCE_LIMITS, maximum_object_size=1024)
    receiver = DynamicTransferReceiver(limits=limits)

    with pytest.raises(FountainDecodeError, match="resource limits"):
        receiver.add_packet(generator.next_packet())
    assert receiver.session_id is None


def test_invalid_bundle_does_not_reserve_sequence_number_or_session() -> None:
    generator = DynamicTransferGenerator(bytes(2 * 512), session_id=SESSION_ID)
    receiver = DynamicTransferReceiver()
    crossing = _packet(
        generator,
        frame_type=FrameType.SYSTEMATIC,
        sequence_number=1,
        source_block_number=0,
        first_esi=1,
        count=2,
        transfer_mode=TransferMode.HYBRID,
    )

    with pytest.raises(FountainDecodeError, match="crosses"):
        receiver.add_packet(crossing)
    assert receiver.session_id is None

    valid_payload = generator.encoder.symbol(0, 0).data
    valid = _packet(
        generator,
        frame_type=FrameType.SYSTEMATIC,
        sequence_number=1,
        source_block_number=0,
        first_esi=0,
        count=1,
        payload=valid_payload,
        transfer_mode=TransferMode.HYBRID,
    )
    assert not receiver.add_packet(valid).duplicate_frame
    assert receiver.session_id == SESSION_ID


def test_receiver_rejects_bundle_esi_overflow_before_acceptance() -> None:
    generator = DynamicTransferGenerator(bytes(512), session_id=SESSION_ID)
    receiver = DynamicTransferReceiver()
    payload = bytes(2 * generator.encoder.profile.symbol_size)
    overflowing_header = replace(
        generator.next_packet().header,
        frame_type=FrameType.REPAIR,
        frame_sequence_number=1,
        encoding_symbol_identifier=0xFFFFFFFF,
        payload_symbol_count=2,
        payload_length=len(payload),
        payload_crc32=zlib.crc32(payload) & 0xFFFFFFFF,
        transfer_mode=TransferMode.HYBRID,
    )
    overflowing = TransferPacket(overflowing_header, payload)

    with pytest.raises(FrameHeaderError, match="ESI space"):
        receiver.add_packet(overflowing)
    assert receiver.session_id is None


def test_receiver_enforces_sequence_zero_and_static_base_semantics() -> None:
    generator = DynamicTransferGenerator(bytes(2 * 512), session_id=SESSION_ID)
    receiver = DynamicTransferReceiver()
    wrong_zero = _packet(
        generator,
        frame_type=FrameType.SYSTEMATIC,
        sequence_number=0,
        source_block_number=0,
        first_esi=0,
        count=1,
        transfer_mode=TransferMode.HYBRID,
    )
    with pytest.raises(FountainDecodeError, match="sequence zero"):
        receiver.add_packet(wrong_zero)

    incomplete_static_base = _packet(
        generator,
        frame_type=FrameType.BASE,
        sequence_number=0,
        source_block_number=0,
        first_esi=0,
        count=1,
        transfer_mode=TransferMode.STATIC,
    )
    with pytest.raises(FountainDecodeError, match="every source symbol"):
        receiver.add_packet(incomplete_static_base)

    oversized = DynamicTransferGenerator(bytes(17 * 512), session_id=SESSION_ID)
    impossible_static_repair = _packet(
        oversized,
        frame_type=FrameType.REPAIR,
        sequence_number=1,
        source_block_number=0,
        first_esi=17,
        count=1,
        transfer_mode=TransferMode.STATIC,
    )
    with pytest.raises(FountainDecodeError, match="does not fit"):
        DynamicTransferReceiver().add_packet(impossible_static_repair)


def test_generator_checks_sequence_and_esi_exhaustion_before_overflow() -> None:
    generator = DynamicTransferGenerator(bytes(20_000), session_id=SESSION_ID)
    generator.next_packet()
    systematic_state = (generator._systematic_block, generator._systematic_esi)
    generator._sequence_number = 0x1_0000_0000

    with pytest.raises(StopIteration, match="sequence number"):
        generator.next_packet()
    assert (generator._systematic_block, generator._systematic_esi) == systematic_state

    one_symbol = DynamicTransferGenerator(bytes(512), session_id=SESSION_ID)
    for _ in range(one_symbol.initial_packet_count):
        one_symbol.next_packet()
    one_symbol._next_repair_esi[0] = 0xFFFFFFFF
    final_esi_packet = one_symbol.next_packet()
    assert final_esi_packet.header.encoding_symbol_identifier == 0xFFFFFFFF
    assert final_esi_packet.header.payload_symbol_count == 1
    with pytest.raises(StopIteration, match="ESI space"):
        one_symbol.next_packet()


def test_exhausted_repair_block_does_not_starve_other_blocks() -> None:
    profile = FountainProfile(symbol_size=64, maximum_source_symbols_per_block=1)
    generator = DynamicTransferGenerator(bytes(2 * 64), session_id=SESSION_ID, profile=profile)
    for _ in range(generator.initial_packet_count):
        generator.next_packet()
    generator._next_repair_esi[0] = 0x1_0000_0000
    generator._next_repair_esi[1] = 0xFFFFFFFF

    packet = generator.next_packet()
    assert packet.header.source_block_number == 1
    assert packet.header.encoding_symbol_identifier == 0xFFFFFFFF
    assert packet.header.payload_symbol_count == 1
    with pytest.raises(StopIteration, match="every unrecovered block"):
        generator.next_packet()


def test_feedback_prioritizes_requested_and_skips_recovered_blocks() -> None:
    profile = FountainProfile(symbol_size=64, maximum_source_symbols_per_block=4)
    generator = DynamicTransferGenerator(
        bytes(10 * 64),
        session_id=SESSION_ID,
        profile=profile,
    )
    assert [generator.encoder.source_symbol_count(block) for block in range(3)] == [4, 3, 3]

    while generator.next_packet().header.frame_type != FrameType.REPAIR:
        pass
    generator.apply_feedback(_feedback(generator, recovered=(True, False, False), requested=(2, 1)))

    assert generator.next_packet().header.source_block_number == 2
    assert generator.next_packet().header.source_block_number == 1

    generator.apply_feedback(_feedback(generator, recovered=(True, True, False), requested=(2,)))
    assert generator.next_packet().header.source_block_number == 2


def test_feedback_validation_rejects_regression_contradiction_and_excess() -> None:
    profile = FountainProfile(symbol_size=64, maximum_source_symbols_per_block=4)
    generator = DynamicTransferGenerator(
        bytes(10 * 64),
        session_id=SESSION_ID,
        profile=profile,
    )
    generator.apply_feedback(_feedback(generator, recovered=(True, False, False)))

    with pytest.raises(ValueError, match="state regressed"):
        generator.apply_feedback(
            _feedback(
                generator,
                recovered=(False, False, False),
                accepted_symbol_count=4,
            )
        )
    with pytest.raises(ValueError, match="recovered block"):
        generator.apply_feedback(
            _feedback(generator, recovered=(True, False, False), requested=(0,))
        )
    with pytest.raises(ValueError, match="exceeds the object"):
        generator.apply_feedback(
            _feedback(
                generator,
                recovered=(True, False, False),
                accepted_symbol_count=11,
            )
        )
    with pytest.raises(ValueError, match="must mark every"):
        generator.apply_feedback(
            _feedback(
                generator,
                recovered=(True, False, False),
                completion_status=CompletionStatus.AUTHENTICATED,
            )
        )


@pytest.mark.parametrize(
    "completion_status",
    [
        CompletionStatus.OBJECT_RECOVERED,
        CompletionStatus.AUTHENTICATED,
        CompletionStatus.REJECTED,
    ],
)
def test_terminal_feedback_stops_stream(completion_status: CompletionStatus) -> None:
    generator = DynamicTransferGenerator(bytes(20_000), session_id=SESSION_ID)
    if completion_status == CompletionStatus.REJECTED:
        recovered = (False,)
        accepted = 0
    else:
        recovered = (True,)
        accepted = generator.encoder.total_source_symbol_count
    generator.apply_feedback(
        _feedback(
            generator,
            recovered=recovered,
            accepted_symbol_count=accepted,
            completion_status=completion_status,
        )
    )

    with pytest.raises(StopIteration):
        generator.next_packet()
