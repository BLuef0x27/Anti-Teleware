"""The engine: one-shot scan and continuous monitor with beacon detection.

Keeps per (process-identity, peer) connection timestamps across samples so it can
spot regular-interval callbacks -- the cadence of silent telemetry.
"""
from __future__ import annotations

import json
import socket
import statistics
import sys
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

from . import baseline, binary_inspect, collect, detect


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class BeaconTracker:
    """Flags a (process, peer) pair whose callbacks arrive at a steady period."""

    def __init__(self, min_samples=4, max_period=3600.0, jitter_ratio=0.25):
        self.min_samples = min_samples
        self.max_period = max_period
        self.jitter_ratio = jitter_ratio
        self._hist: dict[tuple, deque] = defaultdict(lambda: deque(maxlen=16))

    @staticmethod
    def _key(obs) -> tuple:
        return (obs.get("exe") or obs.get("comm"), obs.get("rem_ip"))

    def observe(self, obs, ts: float | None = None) -> bool:
        ts = ts if ts is not None else time.time()
        h = self._hist[self._key(obs)]
        h.append(ts)
        if len(h) < self.min_samples:
            return False
        gaps = [b - a for a, b in zip(h, list(h)[1:])]
        mean = statistics.fmean(gaps)
        if mean <= 0 or mean > self.max_period:
            return False
        stdev = statistics.pstdev(gaps)
        return (stdev / mean) <= self.jitter_ratio


def _reverse_dns(ip: str, timeout: float = 0.5) -> str | None:
    socket.setdefaulttimeout(timeout)
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, socket.herror):
        return None
    finally:
        socket.setdefaulttimeout(None)


class Monitor:
    def __init__(self, allowlist_nets=(), known_readers=None, resolve_dns=False,
                 out_path: str | None = None, min_severity="low",
                 inspect_binaries=False, use_audit=False, audit_window=300.0,
                 baseline_path=None, baseline_learn=False):
        self.allowlist_nets = tuple(allowlist_nets)
        self.known_readers = known_readers
        self.resolve_dns = resolve_dns
        self.out_path = out_path
        self.min_severity = min_severity
        self.inspect_binaries = inspect_binaries
        self.use_audit = use_audit
        self.audit_window = audit_window
        self.beacons = BeaconTracker()
        self.baseline_path = baseline_path
        self.baseline_learn = baseline_learn
        self._baseline = baseline.load(baseline_path) if baseline_path else None

    def run_once(self) -> list[dict]:
        ts = time.time()
        # auditd feed: recent sensitive opens by pid, to catch read-then-close
        # access the FD snapshot missed. Empty (graceful) without root/auditd.
        audit_map = {}
        if self.use_audit and sys.platform.startswith("linux"):
            from . import audit_linux
            audit_map = audit_linux.recent_opens_by_pid(
                self.audit_window, known_readers=self.known_readers)
        findings = []
        for obs in collect.snapshot():
            if self.resolve_dns and obs.get("rem_ip"):
                obs["rem_host"] = _reverse_dns(obs["rem_ip"])
            extra = audit_map.get(obs.get("pid"))
            if extra:  # fold audited opens into the process's sensitive-file view
                merged = list(obs.get("open_files", []))
                for p in extra:
                    if p not in merged:
                        merged.append(p)
                obs["open_files"] = merged
                obs["audit_opened"] = extra
            beaconing = self.beacons.observe(obs, ts)
            # egress baseline: is this a third-party peer the process has never
            # used? In learn mode we only record; in enforce mode we also flag.
            new_dest = False
            if self._baseline is not None and obs.get("rem_ip"):
                ident, dest = baseline.identity(obs), baseline.dest_key(obs)
                party = detect.classify.classify_destination(
                    obs["rem_ip"], self.allowlist_nets)
                if party == "third_party" and dest:
                    was_new = not baseline.is_known(self._baseline, ident, dest)
                    baseline.record(self._baseline, ident, dest, ts)
                    new_dest = was_new and not self.baseline_learn
            # cheap first pass; inspect the binary only if it already looks
            # interesting (or inspection was forced) -- reading MBs per proc
            # on every quiet connection would be wasteful.
            first = detect.score_observation(
                obs, allowlist_nets=self.allowlist_nets, beaconing=beaconing,
                known_readers=self.known_readers, new_destination=new_dest)
            report = None
            if obs.get("pid") and (self.inspect_binaries or first["score"] >= 3):
                report = binary_inspect.inspect_process(
                    obs["pid"], exe=obs.get("exe"), cmdline=obs.get("cmdline"),
                    comm=obs.get("comm"), allowlist_nets=self.allowlist_nets)
            f = detect.score_observation(
                obs, allowlist_nets=self.allowlist_nets, beaconing=beaconing,
                known_readers=self.known_readers, binary_report=report,
                new_destination=new_dest)
            if detect.is_actionable(f, self.min_severity):
                f["observed_at"] = _now_iso()
                findings.append(f)
        findings.sort(key=lambda x: x["score"], reverse=True)
        if self._baseline is not None and self.baseline_path:
            baseline.save(self.baseline_path, self._baseline)
        if self.out_path:
            self._emit(findings)
        return findings

    def run_loop(self, interval: float, on_findings=None):
        print(f"[anti-teleware] monitoring every {interval:g}s "
              f"(min-severity={self.min_severity}); Ctrl-C to stop")
        try:
            while True:
                findings = self.run_once()
                if findings and on_findings:
                    on_findings(findings)
                time.sleep(interval)
        except KeyboardInterrupt:
            print("\n[anti-teleware] stopped")

    def _emit(self, findings):
        with open(self.out_path, "a") as fh:  # append-only audit trail
            for f in findings:
                fh.write(json.dumps(f) + "\n")
