"""D1: per-ID timing rule.

Most CAN IDs are sent periodically. During fitting we learn, for each ID, the
benign range of gaps between consecutive frames. At scoring time a frame whose
gap falls outside that range gets a positive score, scaled by the ID's typical
period. Injection attacks (DoS, spoofing) shorten gaps; a silenced ECU
lengthens them. Masquerade attacks keep the original timing, so this rule is
expected to miss them – that is part of what the study measures.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

import numpy as np

from canids.frames import CANFrame

UNSEEN_FLAG = "flag"    # frames with IDs never seen in training get the maximum score
UNSEEN_SKIP = "skip"    # ... or NaN, to be excluded and counted by the evaluator


@dataclass(frozen=True)
class IdTiming:
    low: float       # lower gap bound (s)
    high: float      # upper gap bound (s)
    period: float    # median gap (s)


class TimingDetector:
    def __init__(
        self,
        lower_quantile: float = 0.001,
        upper_quantile: float = 0.999,
        min_samples: int = 20,
        unseen: str = UNSEEN_FLAG,
        unseen_score: float = 1e6,
    ) -> None:
        if not 0 <= lower_quantile < upper_quantile <= 1:
            raise ValueError("need 0 <= lower_quantile < upper_quantile <= 1")
        if unseen not in (UNSEEN_FLAG, UNSEEN_SKIP):
            raise ValueError(f"unseen must be {UNSEEN_FLAG!r} or {UNSEEN_SKIP!r}")
        self.lower_quantile = lower_quantile
        self.upper_quantile = upper_quantile
        self.min_samples = min_samples
        self.unseen = unseen
        self.unseen_score = unseen_score
        self.table: dict[int, IdTiming] = {}

    def fit(self, frames: Sequence[CANFrame]) -> TimingDetector:
        """Learn per-ID gap ranges from benign frames (sorted by time)."""
        gaps: dict[int, list[float]] = {}
        last: dict[int, float] = {}
        for f in frames:
            if f.can_id in last:
                gaps.setdefault(f.can_id, []).append(f.timestamp - last[f.can_id])
            last[f.can_id] = f.timestamp
        self.table = {}
        for can_id, g in gaps.items():
            if len(g) < self.min_samples:
                continue   # too rare to model; treated as known but unscored
            arr = np.asarray(g)
            period = float(np.median(arr))
            if period <= 0:
                continue
            self.table[can_id] = IdTiming(
                low=float(np.quantile(arr, self.lower_quantile)),
                high=float(np.quantile(arr, self.upper_quantile)),
                period=period,
            )
        self._known = set(last)
        return self

    def score(self, frames: Sequence[CANFrame]) -> np.ndarray:
        """Anomaly score per frame: 0 inside the benign range, larger = more anomalous."""
        if not hasattr(self, "_known"):
            raise RuntimeError("call fit() before score()")
        scores = np.zeros(len(frames), dtype=float)
        last: dict[int, float] = {}
        for i, f in enumerate(frames):
            if f.can_id not in self._known:
                scores[i] = self.unseen_score if self.unseen == UNSEEN_FLAG else np.nan
                continue
            t = self.table.get(f.can_id)
            prev = last.get(f.can_id)
            last[f.can_id] = f.timestamp
            if t is None or prev is None:
                continue
            gap = f.timestamp - prev
            if gap < t.low:
                scores[i] = (t.low - gap) / t.period
            elif gap > t.high:
                scores[i] = (gap - t.high) / t.period
        return scores
