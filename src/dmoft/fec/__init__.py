"""Frame-local and stream-level forward error correction."""

from dmoft.fec.fountain import (
    DMOFT_SYSTEMATIC_LT_V1,
    DMOFT_XF1,
    FountainDecoder,
    FountainEncoder,
    FountainProfile,
    FountainSymbol,
    coefficient_mask,
)
from dmoft.fec.inner import (
    DMOFT_RS_240_200,
    InnerDecodeResult,
    ReedSolomonProfile,
    decode_inner_fec,
    encode_inner_fec,
)
from dmoft.fec.raptorq import (
    DMOFT_RAPTORQ_RFC6330,
    RFC6330_FEC_ENCODING_ID,
    RaptorQBackend,
    RaptorQDecoderAdapter,
    RaptorQEncoderAdapter,
    RaptorQObjectTransmissionInformation,
    RaptorQProfile,
    partition,
)

__all__ = [
    "DMOFT_RAPTORQ_RFC6330",
    "DMOFT_RS_240_200",
    "DMOFT_SYSTEMATIC_LT_V1",
    "DMOFT_XF1",
    "RFC6330_FEC_ENCODING_ID",
    "FountainDecoder",
    "FountainEncoder",
    "FountainProfile",
    "FountainSymbol",
    "InnerDecodeResult",
    "RaptorQBackend",
    "RaptorQDecoderAdapter",
    "RaptorQEncoderAdapter",
    "RaptorQObjectTransmissionInformation",
    "RaptorQProfile",
    "ReedSolomonProfile",
    "coefficient_mask",
    "decode_inner_fec",
    "encode_inner_fec",
    "partition",
]
