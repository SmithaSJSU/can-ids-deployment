import numpy as np
import pytest

from canids.detectors.timing import UNSEEN_SKIP, TimingDetector
from canids.frames import CANFrame


def periodic(can_id: int, period: float, n: int, start: float = 0.0, jitter: float = 0.0, seed: int = 0):
    rng = np.random.default_rng(seed)
    t = start
    out = []
    for _ in range(n):
        out.append(CANFrame(timestamp=float(t), can_id=can_id, data=b"\x00" * 8))
        t += period + rng.uniform(-jitter, jitter)
    return out


def merge(*streams):
    return sorted((f for s in streams for f in s), key=lambda f: f.timestamp)


def test_benign_traffic_scores_near_zero():
    train = merge(periodic(0x100, 0.010, 2000, jitter=0.0005), periodic(0x200, 0.020, 1000, jitter=0.001, seed=1))
    test = merge(periodic(0x100, 0.010, 500, start=30.0, jitter=0.0005, seed=2),
                 periodic(0x200, 0.020, 250, start=30.0, jitter=0.001, seed=3))
    det = TimingDetector().fit(train)
    scores = det.score(test)
    assert np.mean(scores > 0) < 0.02


def test_injection_raises_scores():
    train = periodic(0x100, 0.010, 2000, jitter=0.0005)
    benign = periodic(0x100, 0.010, 500, start=30.0, jitter=0.0005, seed=4)
    injected = [CANFrame(timestamp=30.0 + 0.001 + 0.010 * k, can_id=0x100, data=b"\xff" * 8, label=1)
                for k in range(100, 200)]
    test = merge(benign, injected)
    det = TimingDetector().fit(train)
    scores = det.score(test)
    attack_scores = [s for f, s in zip(test, scores) if f.label == 1]
    assert np.mean(np.array(attack_scores) > 0) > 0.9


def test_unseen_ids_flag_or_skip():
    train = periodic(0x100, 0.010, 200)
    test = [CANFrame(timestamp=1.0, can_id=0x7FF, data=b"")]
    assert TimingDetector().fit(train).score(test)[0] > 0
    assert np.isnan(TimingDetector(unseen=UNSEEN_SKIP).fit(train).score(test)[0])


def test_score_before_fit_raises():
    with pytest.raises(RuntimeError):
        TimingDetector().score([])
