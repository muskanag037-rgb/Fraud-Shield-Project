"""Fraud Shield: shared feature engine + scorer.

The training notebook and the FastAPI service both import this file, so the
features seen in training are computed exactly the same way at serving time.
"""
import json
import math
from collections import deque
from pathlib import Path

import numpy as np

FEATURES = [
    "amount", "log_amount", "hour",
    "velocity_1h", "velocity_24h",
    "amount_zscore", "amount_ratio",
    "is_new_receiver", "is_new_device",
    "hour_familiarity", "log_secs_since_last", "hist_count",
]
BINARY_FEATURES = ["is_new_receiver", "is_new_device"]


class UserState:
    """Rolling behavioural baseline for one sender."""
    __slots__ = ("n", "mean", "m2", "last_ts", "recent", "receivers", "devices", "hours")

    def __init__(self):
        self.n = 0                  # prior transactions
        self.mean = 0.0             # running mean of log1p(amount) (Welford)
        self.m2 = 0.0
        self.last_ts = None
        self.recent = deque()       # timestamps in the last 24h
        self.receivers = set()
        self.devices = set()
        self.hours = [0] * 24       # histogram of usual hours


class FeatureEngine:
    """compute() uses ONLY past transactions; update() then adds the current one."""

    def __init__(self):
        self.users = {}

    def compute(self, sender, receiver, amount, device, ts, hour):
        st = self.users.get(sender) or UserState()
        device = device or "unknown"
        n = st.n
        la = math.log1p(amount)
        std = math.sqrt(st.m2 / (n - 1)) if n > 1 else 0.0
        z = (la - st.mean) / max(std, 0.3) if n >= 3 else 0.0
        ratio = min(amount / max(math.expm1(st.mean), 1e-6), 1000.0) if n > 0 else 1.0
        gap = max(ts - st.last_ts, 0.0) if st.last_ts is not None else 7 * 86400.0
        fam = sum(st.hours[(hour + d) % 24] for d in range(-2, 3)) / n if n else 0.5
        return {
            "amount": float(amount),
            "log_amount": la,
            "hour": int(hour),
            "velocity_1h": sum(1 for t in st.recent if 0 <= ts - t <= 3600),
            "velocity_24h": sum(1 for t in st.recent if 0 <= ts - t <= 86400),
            "amount_zscore": z,
            "amount_ratio": ratio,
            "is_new_receiver": int(receiver not in st.receivers),
            "is_new_device": int(device not in st.devices),
            "hour_familiarity": fam,
            "log_secs_since_last": math.log1p(gap),
            "hist_count": n,
        }

    def update(self, sender, receiver, amount, device, ts, hour):
        st = self.users.get(sender)
        if st is None:
            st = self.users[sender] = UserState()
        la = math.log1p(amount)
        st.n += 1
        d = la - st.mean
        st.mean += d / st.n
        st.m2 += d * (la - st.mean)
        st.last_ts = ts
        st.recent.append(ts)
        while st.recent and ts - st.recent[0] > 86400:
            st.recent.popleft()
        st.receivers.add(receiver)
        st.devices.add(device or "unknown")
        st.hours[int(hour)] += 1


class Scorer:
    """Isolation Forest score (also fed to XGBoost) + XGBoost probability, blended."""

    def __init__(self, iforest, xgb, meta):
        self.iforest, self.xgb, self.meta = iforest, xgb, meta
        self.lo, self.hi = meta["iso_lo"], meta["iso_hi"]
        self.w = meta["ensemble_weight"]
        self.threshold = meta["threshold"]
        self.version = meta["model_version"]

    def iso_norm(self, X):
        raw = -self.iforest.score_samples(X)           # higher = more anomalous
        return np.clip((raw - self.lo) / (self.hi - self.lo), 0.0, 1.0)

    def score_matrix(self, X):
        iso = self.iso_norm(X)
        p = self.xgb.predict_proba(np.column_stack([X, iso]))[:, 1]
        return (1 - self.w) * p + self.w * iso, p, iso

    def score_features(self, feats):
        x = np.array([[feats[k] for k in FEATURES]], dtype=float)
        s, p, i = self.score_matrix(x)
        return float(s[0]), float(p[0]), float(i[0])

    @classmethod
    def load(cls, folder="models"):
        import joblib
        folder = Path(folder)
        meta = json.loads((folder / "meta.json").read_text())
        return cls(joblib.load(folder / "iforest.joblib"), joblib.load(folder / "xgb.joblib"), meta)
