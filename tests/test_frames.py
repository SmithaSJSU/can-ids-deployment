import pytest

from canids.frames import CANFrame, FrameError


def test_valid_frame():
    f = CANFrame(timestamp=0.5, can_id=0x7FF, data=b"\x01\x02")
    assert f.dlc == 2


@pytest.mark.parametrize(
    "kwargs",
    [
        dict(timestamp=float("inf"), can_id=1, data=b""),
        dict(timestamp=-0.1, can_id=1, data=b""),
        dict(timestamp=1, can_id=1, data=b""),            # int, not float
        dict(timestamp=1.0, can_id=-1, data=b""),
        dict(timestamp=1.0, can_id=0x20000000, data=b""),
        dict(timestamp=1.0, can_id=True, data=b""),
        dict(timestamp=1.0, can_id=1, data=b"\x00" * 9),
        dict(timestamp=1.0, can_id=1, data="00"),
        dict(timestamp=1.0, can_id=1, data=b"", label=2),
    ],
)
def test_invalid_frames_raise(kwargs):
    with pytest.raises(FrameError):
        CANFrame(**kwargs)
