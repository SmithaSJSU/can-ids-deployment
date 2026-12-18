"""A validated classic-CAN frame.

Every frame entering the harness passes through ``CANFrame``, which rejects
values a real bus could never carry. Log files are attacker-controlled input,
so validation happens once, here, instead of being scattered through detectors.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

MAX_STANDARD_ID = 0x7FF          # 11-bit identifier
MAX_EXTENDED_ID = 0x1FFFFFFF     # 29-bit identifier
MAX_CLASSIC_DLC = 8              # classic CAN payload limit (CAN FD is out of scope)


class FrameError(ValueError):
    """Raised when a frame's fields are not a valid classic-CAN frame."""


@dataclass(frozen=True, slots=True)
class CANFrame:
    timestamp: float      # seconds, from the capture's own clock
    can_id: int           # arbitration ID
    data: bytes           # payload, 0-8 bytes
    label: int | None = None   # 0 benign, 1 attack, None if unlabelled

    def __post_init__(self) -> None:
        if not isinstance(self.timestamp, float) or not math.isfinite(self.timestamp):
            raise FrameError(f"timestamp must be a finite float, got {self.timestamp!r}")
        if self.timestamp < 0:
            raise FrameError(f"timestamp must be non-negative, got {self.timestamp}")
        if not isinstance(self.can_id, int) or isinstance(self.can_id, bool):
            raise FrameError(f"can_id must be an int, got {type(self.can_id).__name__}")
        if not 0 <= self.can_id <= MAX_EXTENDED_ID:
            raise FrameError(f"can_id out of range: {self.can_id:#x}")
        if not isinstance(self.data, bytes):
            raise FrameError("data must be bytes")
        if len(self.data) > MAX_CLASSIC_DLC:
            raise FrameError(f"payload longer than {MAX_CLASSIC_DLC} bytes: {len(self.data)}")
        if self.label not in (None, 0, 1):
            raise FrameError(f"label must be 0, 1 or None, got {self.label!r}")

    @property
    def dlc(self) -> int:
        return len(self.data)
