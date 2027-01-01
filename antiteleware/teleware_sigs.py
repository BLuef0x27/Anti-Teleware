"""Known-teleware artifact signatures (pure).

Named-file indicators for specific, publicly-reported teleware modules. These
are HIGH-confidence when present but point-in-time and vendor-specific (a module
may be pulled), so they complement -- never replace -- the behavioural signals.
Extend ARTIFACTS via config as new modules are reported.

Seed entry: "Umber Finch", the device-scanning/telemetry module reported inside
Claude Desktop v20.3155.1 (Dec 2026) -- encrypted resources/umber-finch.bin plus
umber-finch.json / -2 / -3 key+report files, fetch-key-then-send-encrypted-report.
Included here vendor-neutrally: covert collection + encrypted report to a server
is teleware regardless of who shipped it. (Reported removed after a closed test.)
"""
from __future__ import annotations

import re

# (compiled regex on a '/'-normalised, lowercased path, label)
ARTIFACTS: tuple[tuple[str, str], ...] = (
    (r"/umber-finch\.bin$", "umber-finch.bin (Umber Finch encrypted module)"),
    (r"/umber-finch(-\d+)?\.json$", "umber-finch*.json (Umber Finch key/report)"),
)

_COMPILED = tuple((re.compile(p, re.IGNORECASE), label) for p, label in ARTIFACTS)


def artifact_hits(paths) -> list[dict]:
    """Return [{path, sig}] for open paths matching a known-teleware artifact."""
    out = []
    for path in paths or ():
        norm = str(path).replace("\\", "/").lower()
        for rx, label in _COMPILED:
            if rx.search(norm):
                out.append({"path": path, "sig": label})
                break
    return out
