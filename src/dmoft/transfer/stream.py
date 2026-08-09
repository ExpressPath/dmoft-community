from __future__ import annotations

import hashlib
import math
import zlib
from collections import deque
from dataclasses import dataclass
from typing import Protocol

from dmoft.errors import FountainDecodeError
from dmoft.fec import (
    DMOFT_RAPTORQ_RFC6330,
    DMOFT_XF1,
    FountainDecoder,
    FountainEncoder,
    FountainProfile,
    FountainSymbol,
    RaptorQBackend,
    RaptorQDecoderAdapter,
    RaptorQEncoderAdapter,
    RaptorQProfile,
)
from dmoft.fec.inner import DMOFT_RS_240_200
from dmoft.optical.image_io import Image
from dmoft.optical.layout import DMOFT_C4_R1_STATIC_LAYOUT, StaticFrameLayout
from dmoft.optical.static_frame import DEFAULT_PIXELS_PER_MODULE
from dmoft.optical.transport_frame import (
    DecodedTransportFrame,
    decode_transport_frame,
    render_transport_frame,
)
from dmoft.optical.transport_header import TransportFrameHeader
from dmoft.protocol import (
    DEFAULT_RESOURCE_LIMITS,
    DMOFT_C4_R1,
    CompletionStatus,
    FrameType,
    OpticalProfile,
    OuterFecId,
    ReceiverFeedback,
    ResourceLimits,
    TransferMode,
    color_code_for_profile,
    optical_profile_for_code,
)

_INITIAL_REPAIR_NUMERATOR = 1
_INITIAL_REPAIR_DENOMINATOR = 5
_MAXIMUM_UINT32 = 0xFFFFFFFF
_MAXIMUM_RAPTORQ_ESI = 0xFF_FFFF


class _SymbolProfile(Protocol):
    @property
    def symbol_size(self) -> int: ...


class _OuterEncoder(Protocol):
    session_id: bytes

    @property
    def profile(self) -> _SymbolProfile: ...

    @property
    def object_length(self) -> int: ...

    @property
    def source_block_count(self) -> int: ...

    @property
    def total_source_symbol_count(self) -> int: ...

    def source_symbol_count(self, source_block_number: int) -> int: ...

    def symbol(
        self,
        source_block_number: int,
        encoding_symbol_identifier: int,
    ) -> FountainSymbol: ...


class _OuterDecoder(Protocol):
    object_length: int
    symbol_size: int

    def source_symbol_count(self, source_block_number: int) -> int: ...

    def add_symbol(self, symbol: FountainSymbol) -> bool: ...

    @property
    def accepted_symbol_count(self) -> int: ...

    @property
    def estimated_progress(self) -> float: ...

    @property
    def can_recover_object(self) -> bool: ...

    def reconstruct(self) -> bytes: ...


@dataclass(frozen=True, slots=True)
class TransferPacket:
    header: TransportFrameHeader
    payload: bytes

    def render(
        self,
        *,
        pixels_per_module: int = DEFAULT_PIXELS_PER_MODULE,
        layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
        limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    ) -> Image:
        return render_transport_frame(
            self.payload,
            self.header,
            pixels_per_module=pixels_per_module,
            layout=layout,
            limits=limits,
        )


@dataclass(frozen=True, slots=True)
class TransferProgress:
    accepted_source_symbols: int
    total_source_symbols: int
    independent_progress: float
    object_recoverable: bool
    duplicate_frame: bool = False


class DynamicTransferGenerator:
    """Generate systematic bundles, initial repairs, then an unlimited repair stream."""

    def __init__(
        self,
        encrypted_container: bytes,
        *,
        session_id: bytes,
        transfer_mode: TransferMode | None = None,
        profile: FountainProfile = DMOFT_XF1,
        outer_fec_profile: OuterFecId = OuterFecId.DMOFT_XF1,
        raptorq_backend: RaptorQBackend | None = None,
        raptorq_profile: RaptorQProfile = DMOFT_RAPTORQ_RFC6330,
        optical_profile: OpticalProfile = DMOFT_C4_R1,
        limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
        layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
    ) -> None:
        if isinstance(outer_fec_profile, bool) or not isinstance(outer_fec_profile, OuterFecId):
            raise ValueError("outer FEC profile must be an OuterFecId value")
        if outer_fec_profile is OuterFecId.DMOFT_XF1:
            if raptorq_backend is not None:
                raise ValueError("RaptorQ backend was supplied for an XF1 transfer")
            encoder: _OuterEncoder = FountainEncoder(
                encrypted_container,
                session_id=session_id,
                profile=profile,
                limits=limits,
            )
        else:
            if raptorq_backend is None:
                raise ValueError("RaptorQ transfer requires an explicitly configured backend")
            encoder = RaptorQEncoderAdapter(
                encrypted_container,
                session_id=session_id,
                backend=raptorq_backend,
                profile=raptorq_profile,
                limits=limits,
            )
        self.encoder = encoder
        self.outer_fec_profile = outer_fec_profile
        maximum_payload = DMOFT_RS_240_200.maximum_payload_for_capacity(
            layout.payload_capacity_bytes_for(
                bits_per_symbol=optical_profile.colors.bits_per_cell,
                pilot_offsets=optical_profile.tile_pilot_offsets,
            )
        )
        self.symbols_per_frame = maximum_payload // profile.symbol_size
        if self.symbols_per_frame < 1:
            raise ValueError("outer-FEC symbol does not fit in a protected optical frame")
        self.symbols_per_frame = min(self.symbols_per_frame, 0xFFFF)
        fits_base = (
            self.encoder.source_block_count == 1
            and self.encoder.total_source_symbol_count <= self.symbols_per_frame
        )
        if transfer_mode is None:
            transfer_mode = TransferMode.STATIC if fits_base else TransferMode.HYBRID
        elif isinstance(transfer_mode, bool) or not isinstance(transfer_mode, TransferMode):
            raise ValueError("transfer mode must be a TransferMode value")
        if transfer_mode == TransferMode.STATIC and not fits_base:
            raise ValueError(
                "static transfer mode requires the complete object to fit in frame zero"
            )
        self.transfer_mode = transfer_mode
        self.layout = layout
        self.optical_profile = optical_profile
        self._sequence_number = 0
        self._systematic_block = 0
        self._systematic_esi = 0
        self._initial_repair_block = 0
        self._initial_repair_emitted = [0] * self.encoder.source_block_count
        self._next_repair_esi = [
            self.encoder.source_symbol_count(block)
            for block in range(self.encoder.source_block_count)
        ]
        self._repair_cursor = 0
        self._requested_blocks: deque[int] = deque()
        self._recovered_blocks = [False] * self.encoder.source_block_count
        self._last_feedback_accepted_symbol_count = 0
        self._stopped = False

    @property
    def session_id(self) -> bytes:
        return self.encoder.session_id

    @property
    def initial_packet_count(self) -> int:
        systematic = sum(
            math.ceil(self.encoder.source_symbol_count(block) / self.symbols_per_frame)
            for block in range(self.encoder.source_block_count)
        )
        repairs = sum(
            math.ceil(self._initial_repair_target(block) / self.symbols_per_frame)
            for block in range(self.encoder.source_block_count)
        )
        return systematic + repairs

    def next_packet(self) -> TransferPacket:
        if self._stopped:
            raise StopIteration("receiver feedback marked this transfer complete")
        if self._sequence_number > _MAXIMUM_UINT32:
            raise StopIteration("frame sequence number space was exhausted")
        systematic = self._next_systematic_bundle()
        if systematic is not None:
            block_number, first_esi, count, payload = systematic
            frame_type = FrameType.BASE if self._sequence_number == 0 else FrameType.SYSTEMATIC
        else:
            repair = None if self._requested_blocks else self._next_initial_repair_bundle()
            if repair is None:
                repair = self._next_continuous_repair_bundle()
            block_number, first_esi, count, payload = repair
            frame_type = FrameType.REPAIR

        header = TransportFrameHeader.for_payload(
            payload,
            frame_type=frame_type,
            transfer_mode=self.transfer_mode,
            session_id=self.encoder.session_id,
            frame_sequence_number=self._sequence_number,
            source_block_number=block_number,
            encoding_symbol_identifier=first_esi,
            payload_symbol_count=count,
            symbol_size=self.encoder.profile.symbol_size,
            source_block_count=self.encoder.source_block_count,
            object_length=self.encoder.object_length,
            color_profile=color_code_for_profile(self.optical_profile),
            outer_fec_profile=self.outer_fec_profile,
            layout=self.layout,
        )
        self._sequence_number += 1
        return TransferPacket(header=header, payload=payload)

    def apply_feedback(self, feedback: ReceiverFeedback) -> None:
        feedback.validate()
        if feedback.session_id != self.session_id:
            raise ValueError("receiver feedback belongs to another session")
        if len(feedback.recovered_source_blocks) != self.encoder.source_block_count:
            raise ValueError("receiver feedback block bitmap has the wrong length")
        total_source_symbols = self.encoder.total_source_symbol_count
        if feedback.accepted_symbol_count > total_source_symbols:
            raise ValueError("receiver feedback accepted-symbol count exceeds the object")
        if feedback.accepted_symbol_count < self._last_feedback_accepted_symbol_count:
            raise ValueError("receiver feedback accepted-symbol count regressed")
        if any(
            recovered and not reported
            for recovered, reported in zip(
                self._recovered_blocks,
                feedback.recovered_source_blocks,
                strict=True,
            )
        ):
            raise ValueError("receiver feedback recovered-block state regressed")
        minimum_accepted = sum(
            self.encoder.source_symbol_count(block)
            for block, recovered in enumerate(feedback.recovered_source_blocks)
            if recovered
        )
        if feedback.accepted_symbol_count < minimum_accepted:
            raise ValueError("receiver feedback cannot account for its recovered blocks")
        if any(
            feedback.recovered_source_blocks[block] for block in feedback.requested_repair_blocks
        ):
            raise ValueError("receiver feedback requests repair for a recovered block")
        if feedback.completion_status in (
            CompletionStatus.OBJECT_RECOVERED,
            CompletionStatus.AUTHENTICATED,
        ) and not all(feedback.recovered_source_blocks):
            raise ValueError("completed receiver feedback must mark every source block recovered")

        self._last_feedback_accepted_symbol_count = feedback.accepted_symbol_count
        self._recovered_blocks = list(feedback.recovered_source_blocks)
        self._requested_blocks = deque(feedback.requested_repair_blocks)
        if feedback.completion_status in (
            CompletionStatus.OBJECT_RECOVERED,
            CompletionStatus.AUTHENTICATED,
            CompletionStatus.REJECTED,
        ) or all(self._recovered_blocks):
            self._stopped = True

    def _next_systematic_bundle(self) -> tuple[int, int, int, bytes] | None:
        while self._systematic_block < self.encoder.source_block_count:
            block = self._systematic_block
            source_count = self.encoder.source_symbol_count(block)
            keep_base_invariant = (
                self._sequence_number == 0 and block == 0 and self._systematic_esi == 0
            )
            if self._recovered_blocks[block] and not keep_base_invariant:
                self._systematic_block += 1
                self._systematic_esi = 0
                continue
            if self._systematic_esi >= source_count:
                self._systematic_block += 1
                self._systematic_esi = 0
                continue
            first_esi = self._systematic_esi
            count = min(self.symbols_per_frame, source_count - first_esi)
            self._systematic_esi += count
            return block, first_esi, count, self._encode_bundle(block, first_esi, count)
        return None

    def _next_initial_repair_bundle(self) -> tuple[int, int, int, bytes] | None:
        while self._initial_repair_block < self.encoder.source_block_count:
            block = self._initial_repair_block
            if self._recovered_blocks[block]:
                self._initial_repair_block += 1
                continue
            target = self._initial_repair_target(block)
            emitted = self._initial_repair_emitted[block]
            if emitted >= target:
                self._initial_repair_block += 1
                continue
            count = min(self.symbols_per_frame, target - emitted)
            first_esi = self._next_repair_esi[block]
            self._initial_repair_emitted[block] += count
            self._next_repair_esi[block] += count
            return block, first_esi, count, self._encode_bundle(block, first_esi, count)
        return None

    def _next_continuous_repair_bundle(self) -> tuple[int, int, int, bytes]:
        block: int | None = None
        for _ in range(len(self._requested_blocks)):
            candidate = self._requested_blocks.popleft()
            if self._next_repair_esi[candidate] <= self._maximum_esi:
                self._requested_blocks.append(candidate)
                block = candidate
                break
        if block is None:
            block = self._next_unrecovered_repair_block()
        first_esi = self._next_repair_esi[block]
        count = min(self.symbols_per_frame, self._maximum_esi + 1 - first_esi)
        self._next_repair_esi[block] += count
        return block, first_esi, count, self._encode_bundle(block, first_esi, count)

    def _next_unrecovered_repair_block(self) -> int:
        for _ in range(self.encoder.source_block_count):
            block = self._repair_cursor
            self._repair_cursor = (self._repair_cursor + 1) % self.encoder.source_block_count
            if (
                not self._recovered_blocks[block]
                and self._next_repair_esi[block] <= self._maximum_esi
            ):
                return block
        raise StopIteration("repair ESI space is exhausted for every unrecovered block")

    def _encode_bundle(self, block: int, first_esi: int, count: int) -> bytes:
        return b"".join(
            self.encoder.symbol(block, first_esi + offset).data for offset in range(count)
        )

    def _initial_repair_target(self, block: int) -> int:
        count = self.encoder.source_symbol_count(block)
        return (
            count * _INITIAL_REPAIR_NUMERATOR + _INITIAL_REPAIR_DENOMINATOR - 1
        ) // _INITIAL_REPAIR_DENOMINATOR

    @property
    def _maximum_esi(self) -> int:
        if self.outer_fec_profile is OuterFecId.RAPTORQ_RFC6330:
            return _MAXIMUM_RAPTORQ_ESI
        return _MAXIMUM_UINT32


class DynamicTransferReceiver:
    """Incrementally reconstruct one encrypted object from validated optical frames."""

    def __init__(
        self,
        *,
        expected_session_id: bytes | None = None,
        profile: FountainProfile = DMOFT_XF1,
        raptorq_backend: RaptorQBackend | None = None,
        raptorq_profile: RaptorQProfile = DMOFT_RAPTORQ_RFC6330,
        limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
        layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
    ) -> None:
        if expected_session_id is not None and (
            type(expected_session_id) is not bytes or len(expected_session_id) != 16
        ):
            raise ValueError("expected session ID must be 16 bytes")
        self.expected_session_id = expected_session_id
        self.profile = profile
        self.raptorq_backend = raptorq_backend
        self.raptorq_profile = raptorq_profile
        self.limits = limits
        self.layout = layout
        self._decoder: _OuterDecoder | None = None
        self._metadata: tuple[bytes, int, int, int, TransferMode, OuterFecId, int] | None = None
        self._seen_sequences: dict[int, bytes] = {}
        self._maximum_frame_sequences = limits.maximum_frame_sequences_per_session

    @property
    def can_recover_object(self) -> bool:
        return self._decoder is not None and self._decoder.can_recover_object

    @property
    def session_id(self) -> bytes | None:
        return self._metadata[0] if self._metadata is not None else None

    @property
    def accepted_symbol_count(self) -> int:
        return self._decoder.accepted_symbol_count if self._decoder is not None else 0

    def process_image(self, image: Image) -> TransferProgress:
        return self.add_decoded_frame(
            decode_transport_frame(
                image,
                layout=self.layout,
                limits=self.limits,
            )
        )

    def add_packet(self, packet: TransferPacket) -> TransferProgress:
        return self._add_payload(packet.header, packet.payload)

    def add_decoded_frame(self, frame: DecodedTransportFrame) -> TransferProgress:
        return self._add_payload(frame.header, frame.payload)

    def reconstruct(self) -> bytes:
        if self._decoder is None:
            raise FountainDecodeError("no valid transfer frame has been accepted")
        return self._decoder.reconstruct()

    def _add_payload(self, header: TransportFrameHeader, payload: bytes) -> TransferProgress:
        header.validate(layout=self.layout)
        if self.expected_session_id is not None and header.session_id != self.expected_session_id:
            raise FountainDecodeError("transport frame belongs to an unexpected session")
        if len(payload) != header.payload_symbol_count * header.symbol_size:
            raise FountainDecodeError("frame payload dimensions are inconsistent")
        if zlib.crc32(payload) & 0xFFFFFFFF != header.payload_crc32:
            raise FountainDecodeError("packet payload CRC32 does not match its header")
        metadata = (
            header.session_id,
            header.object_length,
            header.symbol_size,
            header.source_block_count,
            header.transfer_mode,
            header.outer_fec_profile,
            int(header.color_profile),
        )
        new_decoder: _OuterDecoder | None = None
        if self._metadata is None:
            try:
                if header.outer_fec_profile is OuterFecId.DMOFT_XF1:
                    new_decoder = FountainDecoder(
                        object_length=header.object_length,
                        session_id=header.session_id,
                        symbol_size=header.symbol_size,
                        source_block_count=header.source_block_count,
                        profile=self.profile,
                        limits=self.limits,
                    )
                else:
                    if self.raptorq_backend is None:
                        raise ValueError(
                            "RaptorQ frame requires an explicitly configured RFC 6330 backend"
                        )
                    new_decoder = RaptorQDecoderAdapter(
                        object_length=header.object_length,
                        session_id=header.session_id,
                        symbol_size=header.symbol_size,
                        source_block_count=header.source_block_count,
                        backend=self.raptorq_backend,
                        profile=self.raptorq_profile,
                        limits=self.limits,
                    )
            except ValueError as error:
                raise FountainDecodeError(
                    "transport metadata violates receiver resource limits"
                ) from error
        elif metadata != self._metadata:
            raise FountainDecodeError("transport metadata changed within the session")
        decoder = new_decoder if new_decoder is not None else self._decoder
        assert decoder is not None

        source_count = decoder.source_symbol_count(header.source_block_number)
        first_esi = header.encoding_symbol_identifier
        final_esi = first_esi + header.payload_symbol_count - 1
        maximum_esi = (
            _MAXIMUM_RAPTORQ_ESI
            if header.outer_fec_profile is OuterFecId.RAPTORQ_RFC6330
            else _MAXIMUM_UINT32
        )
        if final_esi > maximum_esi:
            raise FountainDecodeError("bundled frame exceeds the encoding-symbol ID space")
        is_systematic_bundle = first_esi < source_count
        if is_systematic_bundle and final_esi >= source_count:
            raise FountainDecodeError("bundled frame crosses the systematic/repair boundary")
        if header.frame_type == FrameType.REPAIR and is_systematic_bundle:
            raise FountainDecodeError("repair frame contains systematic symbols")
        if header.frame_type in (FrameType.BASE, FrameType.SYSTEMATIC) and not is_systematic_bundle:
            raise FountainDecodeError("systematic frame contains repair symbols")
        if header.frame_sequence_number == 0 and header.frame_type != FrameType.BASE:
            raise FountainDecodeError("frame sequence zero must be the base frame")
        if header.frame_type == FrameType.BASE and (
            header.frame_sequence_number != 0 or header.source_block_number != 0 or first_esi != 0
        ):
            raise FountainDecodeError("base frame must start sequence, block, and ESI zero")
        if header.transfer_mode == TransferMode.STATIC:
            if header.source_block_count != 1:
                raise FountainDecodeError("static transfer must contain exactly one source block")
            optical_profile = optical_profile_for_code(header.color_profile)
            encoded_capacity = self.layout.payload_capacity_bytes_for(
                bits_per_symbol=optical_profile.colors.bits_per_cell,
                pilot_offsets=optical_profile.tile_pilot_offsets,
            )
            maximum_static_symbols = (
                DMOFT_RS_240_200.maximum_payload_for_capacity(encoded_capacity)
                // header.symbol_size
            )
            if source_count > maximum_static_symbols:
                raise FountainDecodeError("static transfer object does not fit in the base frame")
            if header.frame_type == FrameType.SYSTEMATIC:
                raise FountainDecodeError(
                    "static transfer cannot contain systematic continuation frames"
                )
            if header.frame_type == FrameType.BASE and header.payload_symbol_count != source_count:
                raise FountainDecodeError("static base frame must contain every source symbol")

        digest = hashlib.sha256(header.to_bytes(layout=self.layout) + payload).digest()
        previous = self._seen_sequences.get(header.frame_sequence_number)
        if previous is not None:
            if previous != digest:
                raise FountainDecodeError("frame sequence number was reused with different data")
            return self._progress(duplicate=True)
        if len(self._seen_sequences) >= self._maximum_frame_sequences:
            raise FountainDecodeError("frame-sequence limit exceeded for session")

        for offset in range(header.payload_symbol_count):
            start = offset * header.symbol_size
            symbol = FountainSymbol(
                source_block_number=header.source_block_number,
                encoding_symbol_identifier=first_esi + offset,
                source_symbol_count=source_count,
                symbol_size=header.symbol_size,
                data=payload[start : start + header.symbol_size],
            )
            decoder.add_symbol(symbol)
        if new_decoder is not None:
            self._metadata = metadata
            self._decoder = new_decoder
        self._seen_sequences[header.frame_sequence_number] = digest
        return self._progress(duplicate=False)

    def _progress(self, *, duplicate: bool) -> TransferProgress:
        assert self._decoder is not None
        total = math.ceil(self._decoder.object_length / self._decoder.symbol_size)
        return TransferProgress(
            accepted_source_symbols=self._decoder.accepted_symbol_count,
            total_source_symbols=total,
            independent_progress=self._decoder.estimated_progress,
            object_recoverable=self._decoder.can_recover_object,
            duplicate_frame=duplicate,
        )


class DynamicTransferSessionManager:
    """Bounded discovery for interleaved, initially unknown optical sessions.

    A low-level ``DynamicTransferReceiver`` intentionally owns exactly one
    session.  Camera and directory discovery use this manager so one valid
    foreign frame cannot irreversibly bind the whole capture operation.
    """

    def __init__(
        self,
        *,
        profile: FountainProfile = DMOFT_XF1,
        raptorq_backend: RaptorQBackend | None = None,
        raptorq_profile: RaptorQProfile = DMOFT_RAPTORQ_RFC6330,
        limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
        layout: StaticFrameLayout = DMOFT_C4_R1_STATIC_LAYOUT,
    ) -> None:
        self.profile = profile
        self.raptorq_backend = raptorq_backend
        self.raptorq_profile = raptorq_profile
        self.limits = limits
        self.layout = layout
        self._sessions: dict[bytes, DynamicTransferReceiver] = {}
        self._completed_session_id: bytes | None = None

    @property
    def can_recover_object(self) -> bool:
        return self._completed_session_id is not None

    @property
    def session_id(self) -> bytes | None:
        return self._completed_session_id

    @property
    def active_session_count(self) -> int:
        return len(self._sessions)

    @property
    def accepted_symbol_count(self) -> int:
        if self._completed_session_id is not None:
            return self._sessions[self._completed_session_id].accepted_symbol_count
        return sum(receiver.accepted_symbol_count for receiver in self._sessions.values())

    def process_image(self, image: Image) -> TransferProgress:
        return self.add_decoded_frame(
            decode_transport_frame(
                image,
                layout=self.layout,
                limits=self.limits,
            )
        )

    def add_packet(self, packet: TransferPacket) -> TransferProgress:
        packet.header.validate(layout=self.layout)
        receiver, is_new = self._candidate(packet.header.session_id)
        progress = receiver.add_packet(packet)
        return self._accept_candidate(packet.header.session_id, receiver, is_new, progress)

    def add_decoded_frame(self, frame: DecodedTransportFrame) -> TransferProgress:
        frame.header.validate(layout=self.layout)
        receiver, is_new = self._candidate(frame.header.session_id)
        progress = receiver.add_decoded_frame(frame)
        return self._accept_candidate(frame.header.session_id, receiver, is_new, progress)

    def reconstruct(self) -> bytes:
        if self._completed_session_id is None:
            raise FountainDecodeError("no discovered session is recoverable")
        return self._sessions[self._completed_session_id].reconstruct()

    def _candidate(self, session_id: bytes) -> tuple[DynamicTransferReceiver, bool]:
        if self._completed_session_id is not None and session_id != self._completed_session_id:
            raise FountainDecodeError("another optical session is already recoverable")
        receiver = self._sessions.get(session_id)
        if receiver is not None:
            return receiver, False
        if len(self._sessions) >= self.limits.maximum_active_sessions:
            raise FountainDecodeError("active optical-session limit exceeded")
        return (
            DynamicTransferReceiver(
                expected_session_id=session_id,
                profile=self.profile,
                raptorq_backend=self.raptorq_backend,
                raptorq_profile=self.raptorq_profile,
                limits=self.limits,
                layout=self.layout,
            ),
            True,
        )

    def _accept_candidate(
        self,
        session_id: bytes,
        receiver: DynamicTransferReceiver,
        is_new: bool,
        progress: TransferProgress,
    ) -> TransferProgress:
        if is_new:
            self._sessions[session_id] = receiver
        if progress.object_recoverable:
            self._completed_session_id = session_id
        return progress
