"""Public exception hierarchy for the DMOFT reference implementation."""


class DmoftError(Exception):
    """Base class for expected DMOFT errors."""


class FrameCapacityError(DmoftError):
    """Raised when a payload does not fit in the selected optical frame."""


class FrameDecodeError(DmoftError):
    """Base class for optical frame decoding failures."""


class FrameNotDetectedError(FrameDecodeError):
    """Raised when no plausible monochrome frame border is found."""


class FrameHeaderError(FrameDecodeError):
    """Raised when the robust monochrome header cannot be validated."""


class CalibrationError(FrameDecodeError):
    """Raised when the observed color references cannot define a safe palette."""


class UncorrectableFrameError(FrameDecodeError):
    """Raised when one or more payload cells must be treated as erasures."""


class PayloadIntegrityError(FrameDecodeError):
    """Raised when reconstructed bytes fail their laboratory checksum."""


class FountainDecodeError(DmoftError):
    """Raised when outer-FEC equations are invalid or inconsistent."""


class RaptorQBackendError(DmoftError):
    """Raised when an injected RFC 6330 backend violates its adapter contract."""


class FastLaneError(DmoftError):
    """Raised when a compact application fast-lane object is invalid."""


class ContainerError(DmoftError):
    """Raised when a secure container is malformed or unauthenticated."""


class ReplayError(DmoftError):
    """Raised when persistent replay protection cannot safely accept a session."""
