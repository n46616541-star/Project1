"""
REAL MODULE — not simulated.

Trains an Isolation Forest on synthetic "normal" network session
features, then scores incoming sessions to flag genuine statistical
anomalies. This is the one piece of SENTINEL that does actual
unsupervised ML — everything else in the dashboard (network mesh,
DNA hex strings, latency counters) is cosmetic simulation.

Features used per session:
    - duration_sec       : connection duration
    - packet_count        : number of packets in session
    - avg_packet_size      : average payload size (bytes)
    - port_entropy        : Shannon entropy of ports touched (scan behavior)
    - failed_auth_count   : number of failed auth attempts
    - request_rate        : requests per second

You can swap generate_normal_traffic() for a real historical CSV of
your own logs (CDR/IPDR-style) and it will work unchanged.
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

FEATURES = [
    "duration_sec",
    "packet_count",
    "avg_packet_size",
    "port_entropy",
    "failed_auth_count",
    "request_rate",
]

ATTACK_TYPES = [
    "SSH Brute Force",
    "Port Scan",
    "SQL Injection Attempt",
    "Privilege Escalation",
    "Data Exfiltration",
    "DNS Tunneling",
]

SRC_COUNTRIES = ["RU", "CN", "US", "NL", "BR", "IN", "KP", "VN"]


def _entropy(counts):
    counts = np.array(counts, dtype=float)
    probs = counts / counts.sum()
    probs = probs[probs > 0]
    return float(-(probs * np.log2(probs)).sum())


def generate_normal_traffic(n=800, seed=42):
    """Synthetic baseline of legitimate, low-variance traffic."""
    rng = np.random.default_rng(seed)
    df = pd.DataFrame({
        "duration_sec": rng.normal(12, 4, n).clip(0.5, None),
        "packet_count": rng.normal(40, 12, n).clip(1, None),
        "avg_packet_size": rng.normal(512, 80, n).clip(20, None),
        "port_entropy": rng.normal(0.4, 0.2, n).clip(0, None),
        "failed_auth_count": rng.poisson(0.1, n),
        "request_rate": rng.normal(2, 0.8, n).clip(0.1, None),
    })
    return df


def generate_live_session(rng, force_anomalous=None):
    """
    Generate one incoming session. If force_anomalous is None, ~18%
    chance it's a real attack pattern (used to feed the live stream).
    Returns (feature_dict, is_actually_attack, meta).
    """
    is_attack = force_anomalous if force_anomalous is not None else (rng.random() < 0.18)

    if is_attack:
        pattern = rng.choice(ATTACK_TYPES)
        feats = {
            "duration_sec": float(rng.normal(2, 1.5) if "Scan" in pattern else rng.normal(45, 20)),
            "packet_count": float(rng.normal(300, 150)),
            "avg_packet_size": float(rng.normal(120, 60)),
            "port_entropy": float(rng.uniform(2.0, 3.5) if "Scan" in pattern else rng.uniform(0.5, 1.5)),
            "failed_auth_count": int(rng.poisson(8)) if "Brute" in pattern or "Priv" in pattern else int(rng.poisson(0.5)),
            "request_rate": float(rng.uniform(15, 60)),
        }
    else:
        pattern = "Benign"
        feats = {
            "duration_sec": float(rng.normal(12, 4)),
            "packet_count": float(rng.normal(40, 12)),
            "avg_packet_size": float(rng.normal(512, 80)),
            "port_entropy": float(rng.normal(0.4, 0.2)),
            "failed_auth_count": int(rng.poisson(0.1)),
            "request_rate": float(rng.normal(2, 0.8)),
        }

    for k in feats:
        if k != "failed_auth_count":
            feats[k] = max(feats[k], 0.01)

    meta = {
        "src_ip": f"{rng.integers(1,223)}.{rng.integers(0,255)}.{rng.integers(0,255)}.{rng.integers(1,255)}",
        "country": rng.choice(SRC_COUNTRIES),
        "true_pattern": pattern,
    }
    return feats, is_attack, meta


class AnomalyEngine:
    """Wraps a fitted IsolationForest + scaler for reuse across the app."""

    def __init__(self, contamination=0.12, seed=42):
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            n_estimators=200,
            contamination=contamination,
            random_state=seed,
        )
        self._fit()

    def _fit(self):
        baseline = generate_normal_traffic()
        X = self.scaler.fit_transform(baseline[FEATURES])
        self.model.fit(X)

    def score(self, feature_dict):
        """
        Returns (is_anomalous: bool, anomaly_score: float in [0,1], raw_score: float)
        Higher anomaly_score = more anomalous. Uses the model's own
        decision_function, rescaled to a 0-1 confidence for display.
        """
        x = pd.DataFrame([feature_dict])[FEATURES]
        x_scaled = self.scaler.transform(x)
        pred = self.model.predict(x_scaled)[0]          # -1 = anomaly, 1 = normal
        raw = self.model.decision_function(x_scaled)[0]  # higher = more normal

        # rescale decision_function (~ -0.5..0.5) to a 0-1 "threat confidence"
        confidence = float(np.clip(0.5 - raw, 0, 1))
        return pred == -1, confidence, float(raw)
