from __future__ import annotations

import inspect

import cbor2
import numpy as np
import pytest

from dmoft.container.cbor import canonical_cbor_dumps
from dmoft.errors import FastLaneError, FountainDecodeError
from dmoft.slh_dsa import (
    SLH_DSA_PARAMETER_SETS,
    SlhDsaFastLaneReceiver,
    SlhDsaMessageDigestId,
    SlhDsaParameterSetId,
    SlhDsaSignatureMode,
    create_fast_lane_transfer,
    receive_fast_lane_images,
)
from dmoft.transfer import DynamicTransferGenerator

SESSION_ID = bytes.fromhex("00112233445566778899aabbccddeeff")


def _transfer(parameter_set: SlhDsaParameterSetId = SlhDsaParameterSetId.SHA2_128S):
    profile = SLH_DSA_PARAMETER_SETS[parameter_set]
    return create_fast_lane_transfer(
        parameter_set=parameter_set,
        session_id=SESSION_ID,
        mode=SlhDsaSignatureMode.PURE,
        application_context=b"wallet-signature",
        message=b"transaction bytes",
        message_digest_algorithm=SlhDsaMessageDigestId.SHA256,
        signature=bytes((index * 7) % 256 for index in range(profile.signature_size)),
        public_key=bytes((index * 11) % 256 for index in range(profile.public_key_size)),
    )


def test_fast_lane_packet_stream_round_trip_is_systematic_first() -> None:
    transfer = _transfer(SlhDsaParameterSetId.SHAKE_256F)
    receiver = SlhDsaFastLaneReceiver(expected_session_id=SESSION_ID)
    packets = [transfer.frames.next_packet() for _ in range(transfer.frames.initial_packet_count)]

    assert packets[0].header.frame_type.name == "BASE"
    assert all(
        packet.header.frame_type.name != "REPAIR"
        for packet in packets
        if packet.header.encoding_symbol_identifier
        < transfer.frames.encoder.source_symbol_count(packet.header.source_block_number)
    )
    for packet in packets:
        receiver.add_packet(packet)
        if receiver.can_recover_object:
            break

    assert receiver.reconstruct() == transfer.signature_object


def test_transfer_creation_requires_preexisting_session() -> None:
    session_parameter = inspect.signature(create_fast_lane_transfer).parameters["session_id"]

    assert session_parameter.kind == inspect.Parameter.KEYWORD_ONLY
    assert session_parameter.default is inspect.Parameter.empty


def test_fast_lane_reads_already_captured_optical_images() -> None:
    transfer = _transfer()
    image = transfer.frames.next_packet().render(pixels_per_module=8)

    recovered = receive_fast_lane_images([image], expected_session_id=SESSION_ID)

    assert recovered == transfer.signature_object


def test_fast_lane_discards_damaged_image_before_valid_frame() -> None:
    transfer = _transfer()
    valid = transfer.frames.next_packet().render(pixels_per_module=8)
    damaged = np.full_like(valid, 255)

    recovered = receive_fast_lane_images(
        [damaged, valid],
        expected_session_id=SESSION_ID,
    )

    assert recovered == transfer.signature_object


def test_receiver_rejects_cross_layer_session_mismatch() -> None:
    transfer = _transfer()
    wrong_session = bytes(reversed(SESSION_ID))
    generator = DynamicTransferGenerator(
        transfer.encoded_object,
        session_id=wrong_session,
    )
    receiver = SlhDsaFastLaneReceiver()
    for _ in range(generator.initial_packet_count):
        receiver.add_packet(generator.next_packet())
        if receiver.can_recover_object:
            break

    with pytest.raises(FountainDecodeError, match="session IDs disagree"):
        receiver.reconstruct()


def test_receiver_rejects_malformed_reconstructed_object() -> None:
    transfer = _transfer()
    document = cbor2.loads(transfer.encoded_object)
    document[5] = b"unbound-context"
    malformed = canonical_cbor_dumps(document)
    generator = DynamicTransferGenerator(malformed, session_id=SESSION_ID)
    receiver = SlhDsaFastLaneReceiver()
    for _ in range(generator.initial_packet_count):
        receiver.add_packet(generator.next_packet())
        if receiver.can_recover_object:
            break

    with pytest.raises(FastLaneError, match="not bound"):
        receiver.reconstruct()


def test_incomplete_image_sequence_and_invalid_receiver_limit_are_rejected() -> None:
    with pytest.raises(FountainDecodeError, match="ended"):
        receive_fast_lane_images([])
    with pytest.raises(ValueError, match=r"1\.\.65536"):
        SlhDsaFastLaneReceiver(maximum_fast_lane_size=0)
    with pytest.raises(ValueError, match=r"1\.\.65536"):
        SlhDsaFastLaneReceiver(maximum_fast_lane_size=True)  # type: ignore[arg-type]


def test_object_size_respects_receiver_resource_limit() -> None:
    transfer = _transfer()
    receiver = SlhDsaFastLaneReceiver(maximum_fast_lane_size=100)

    with pytest.raises(FountainDecodeError, match="resource limits"):
        receiver.add_packet(transfer.frames.next_packet())
    assert receiver.session_id is None
