"""Sequential port scan detector.

Detects scans whose destination ports are visited in near-sequential order
(e.g. 1,2,3,4...), a signature that rate-based and shape-based detectors can
miss. Tuned against netrecon's default sequential scan.
"""

from __future__ import annotations

from datetime import datetime, timezone

import numpy as np
import pandas as pd

from sigwood.common.finding import DetectorContext, Finding, MethodTag, Severity

DETECTOR_NAME = "sequential"
STATUS = "available"
IN_DEFAULT_HUNT: bool = True

REQUIRED_LOGS = [
    {"source": "zeek_dir", "pattern": "conn*.log*"},
]
OPTIONAL_LOGS: list[dict] = []

DEFAULT_CONFIG = {
    "min_ports": 10,        # need at least this many distinct ports
    "max_gap": 2,           # allow gaps of up to this between sorted ports
    "sequential_ratio": 0.8,  # fraction of consecutive pairs within max_gap
}

DETECTOR_METHOD = MethodTag("pattern", named=False)
DETECTOR_MISSION: str = (
    "a scan that walks ports in order — the fingerprint of an automated "
    "sequential scanner"
)


def validate_config(cfg: dict) -> None:
    """Validate the detector's config section."""
    if not isinstance(cfg, dict):
        raise ValueError("[detectors.sequential] must be a table")
    for key in ("min_ports", "max_gap"):
        v = cfg.get(key, DEFAULT_CONFIG[key])
        if isinstance(v, bool) or not isinstance(v, int) or v < 1:
            raise ValueError(f"[detectors.sequential].{key} must be a positive integer")
    v = cfg.get("sequential_ratio", DEFAULT_CONFIG["sequential_ratio"])
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= float(v) <= 1:
        raise ValueError("[detectors.sequential].sequential_ratio must be 0..1")


def run(context: DetectorContext) -> list[Finding]:
    """Detect sequential port scanning from conn.log."""
    cfg = {**DEFAULT_CONFIG, **context.config}
    min_ports = cfg["min_ports"]
    max_gap = cfg["max_gap"]
    seq_ratio = cfg["sequential_ratio"]

    df = context.logs.get("conn*.log*")
    if df is None or df.empty:
        return []

    for col in ("src", "dst", "port", "ts"):
        if col not in df.columns:
            return []

    df = df.copy()
    df["port"] = pd.to_numeric(df["port"], errors="coerce")
    df["ts"] = pd.to_numeric(df["ts"], errors="coerce")
    df = df[df["port"].notna() & df["ts"].notna()]

    findings: list[Finding] = []

    for (src, dst), grp in df.groupby(["src", "dst"]):
        ports = sorted(grp["port"].astype(int).unique().tolist())
        if len(ports) < min_ports:
            continue

        gaps = np.diff(ports)
        within = (gaps <= max_gap).sum()
        ratio = within / len(gaps) if len(gaps) else 0.0

        if ratio < seq_ratio:
            continue

        severity = Severity.HIGH if ratio >= 0.95 else Severity.MEDIUM
        description = (
            f"{src} scanned {dst} across {len(ports)} ports in near-sequential "
            f"order ({ratio:.0%} of consecutive pairs within {max_gap} ports) — "
            "the signature of an automated sequential scanner."
        )
        evidence = {
            "src": src,
            "dst": dst,
            "distinct_ports": len(ports),
            "sequential_ratio": round(float(ratio), 3),
            "port_range": f"{ports[0]}-{ports[-1]}",
            "total_conns": len(grp),
        }
        findings.append(
            Finding(
                detector=DETECTOR_NAME,
                severity=severity,
                title=f"{src} → {dst}",
                description=description,
                evidence=evidence,
                next_steps=[
                    "Confirm whether the source is an authorized scanner",
                    "Pivot to conn.log to review the full connection history",
                ],
                ts_generated=datetime.now(tz=timezone.utc),
                data_window=context.data_window,
            )
        )

    return findings
