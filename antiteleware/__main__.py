"""CLI:  python -m antiteleware {scan,monitor,version}

  scan                 one-shot sweep, human-readable report
  monitor --interval   continuous watch, appends findings to a JSONL trail
"""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .monitor import Monitor

_SEV_COLOR = {"critical": "\033[1;31m", "high": "\033[31m",
              "medium": "\033[33m", "low": "\033[36m", "none": ""}
_RESET = "\033[0m"


def _load_allowlist(path):
    if not path:
        return (), None
    with open(path) as fh:
        cfg = json.load(fh)
    return tuple(cfg.get("allowlist_nets", [])), cfg.get("known_readers")


def _print_finding(f, color):
    tag = f["severity"].upper()
    if color and sys.stdout.isatty():
        tag = f"{_SEV_COLOR.get(f['severity'],'')}{tag}{_RESET}"
    d = f["destination"]
    print(f"  [{tag}] score={f['score']} pid={f['pid']} {f['comm']!r} "
          f"-> {d['ip']}:{d['port']} ({d['party']})"
          + (f" [{d['host']}]" if d.get("host") else ""))
    print(f"        signals: {', '.join(f['signals']) or '-'}")
    if f["sensitive_access"]:
        cats = ", ".join(sorted({h['category'] for h in f['sensitive_access']}))
        print(f"        reading: {cats}")
    if f.get("reverse_shell_fd"):
        print("        !! reverse-shell: std streams are the outbound socket")
    if f.get("teleware_artifacts"):
        print("        !! known teleware artifact: "
              + ", ".join(a["sig"] for a in f["teleware_artifacts"]))
    bi = f.get("binary_inspection")
    if bi:
        if bi.get("third_party_hosts"):
            print(f"        binary hosts: {', '.join(bi['third_party_hosts'][:6])}")
        if bi.get("script_api"):
            print(f"        exfil APIs: {', '.join(bi['script_api'][:6])}")
        if bi.get("capture_api"):
            print(f"        capture APIs: {', '.join(bi['capture_api'][:6])}")
        if bi.get("crypto_api"):
            print(f"        crypto APIs: {', '.join(bi['crypto_api'][:6])}")
        if bi.get("crypto_libs"):
            print(f"        crypto libs: {', '.join(bi['crypto_libs'][:6])}")
        if bi.get("suspect_tokens"):
            print(f"        suspect: {', '.join(bi['suspect_tokens'][:6])}")
    if f["exe"]:
        print(f"        exe: {f['exe']}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="antiteleware", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-a", "--allowlist", help="JSON allowlist config")
    common.add_argument("--resolve-dns", action="store_true",
                        help="reverse-DNS peers (slower, emits lookups)")
    common.add_argument("--min-severity", default="low",
                        choices=["low", "medium", "high", "critical"])
    common.add_argument("--inspect-binaries", action="store_true",
                        help="read every process's binary/script, not just "
                             "already-suspicious ones (slower)")
    common.add_argument("--audit", action="store_true",
                        help="(Linux) fold in recent sensitive file-opens from the "
                             "audit log, catching read-then-close access the FD "
                             "snapshot misses (needs auditd + a watch rule + root)")
    common.add_argument("--baseline", metavar="FILE",
                        help="egress baseline JSON: flag a third-party peer a "
                             "process has never contacted before (novelty signal)")
    common.add_argument("--learn", action="store_true",
                        help="with --baseline: only LEARN peers (record, never "
                             "flag) -- run this during a known-good window first")

    s = sub.add_parser("scan", parents=[common], help="one-shot sweep")
    s.add_argument("--json", action="store_true", help="emit findings as JSONL")
    s.add_argument("--format", choices=["text", "jsonl", "ecs", "cef", "vantage"],
                   default="text",
                   help="ecs/cef = SIEM ingest; vantage = vantage-soc analyst Alert")
    s.add_argument("--no-color", action="store_true")

    m = sub.add_parser("monitor", parents=[common], help="continuous watch")
    m.add_argument("-i", "--interval", type=float, default=30.0)
    m.add_argument("-o", "--out", default="findings.jsonl",
                   help="append-only JSONL trail")

    sub.add_parser("version", help="print version")
    args = p.parse_args(argv)

    if args.cmd == "version":
        from .collect import platform_name
        print(f"anti-teleware {__version__} (platform: {platform_name()})")
        return 0

    nets, readers = _load_allowlist(args.allowlist)
    mon = Monitor(allowlist_nets=nets, known_readers=readers,
                  resolve_dns=args.resolve_dns, min_severity=args.min_severity,
                  inspect_binaries=args.inspect_binaries, use_audit=args.audit,
                  baseline_path=args.baseline, baseline_learn=args.learn,
                  out_path=getattr(args, "out", None))

    if args.cmd == "scan":
        findings = mon.run_once()
        fmt = "jsonl" if args.json else args.format
        if fmt in ("ecs", "vantage"):
            from .formats import FORMATTERS
            for f in findings:
                print(json.dumps(FORMATTERS[fmt](f)))
        elif fmt == "cef":
            from .formats import to_cef
            for f in findings:
                print(to_cef(f))
        elif fmt == "jsonl":
            for f in findings:
                print(json.dumps(f))
        else:
            print(f"anti-teleware scan: {len(findings)} finding(s) "
                  f">= {args.min_severity}")
            for f in findings:
                _print_finding(f, color=not args.no_color)
            if not findings:
                print("  clean -- no covert-exfil pattern observed")
        return 2 if findings else 0

    if args.cmd == "monitor":
        mon.run_loop(args.interval,
                     on_findings=lambda fs: [
                         _print_finding(f, color=True) for f in fs])
        return 0


if __name__ == "__main__":
    sys.exit(main())
