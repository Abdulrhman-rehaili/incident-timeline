"""Merge logs into one UTC timeline and report attacker activity."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import __version__
from .analysis import investigate
from .parsers import AuthLog, access_log, load, merge, zeek_conn
from .report import to_csv, to_markdown


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="irtimeline", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--auth", type=Path, action="append", default=[], help="Linux auth.log")
    parser.add_argument("--web", type=Path, action="append", default=[], help="access log")
    parser.add_argument(
        "--zeek", type=Path, action="append", default=[], help="Zeek conn.log (JSON)"
    )
    parser.add_argument(
        "--year", type=int, default=datetime.now().year, help="year of the first auth.log line"
    )
    parser.add_argument("--timezone", default="UTC", help="time zone of auth.log, e.g. Asia/Riyadh")
    parser.add_argument("--out", type=Path, help="folder for report.md and timeline.csv")
    args = parser.parse_args(argv)
    if not (args.auth or args.web or args.zeek):
        parser.error("give at least one log with --auth, --web or --zeek")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    try:
        zone = ZoneInfo(args.timezone)
        evidence = [load(path, "auth.log", AuthLog(args.year, zone)) for path in args.auth]
        evidence += [load(path, "access log", access_log) for path in args.web]
        evidence += [load(path, "Zeek conn", zeek_conn) for path in args.zeek]
    except (ZoneInfoNotFoundError, ValueError):
        print(f"error: unknown time zone '{args.timezone}'", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    for item in evidence:
        if item.unreadable:
            first = ", ".join(map(str, item.unreadable[:5]))
            count = len(item.unreadable)
            print(f"warning: {item.path}: {count} unreadable line(s): {first}", file=sys.stderr)

    events = merge(evidence)
    incident = investigate(events)
    report = to_markdown(incident, evidence)
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "report.md").write_text(report, encoding="utf-8", newline="\n")
        timeline = to_csv(events, incident.timeline)
        (args.out / "timeline.csv").write_text(timeline, encoding="utf-8", newline="\n")
        print(f"{len(incident.findings)} finding(s), report in {args.out / 'report.md'}")
    else:
        print(report)
    return int(bool(incident.attacker_ips))
