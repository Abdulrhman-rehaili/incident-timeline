"""Parsers that turn each log format into the same Event record, in UTC."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, tzinfo
from pathlib import Path


@dataclass
class Event:
    time: datetime
    source: str  # file name and line, so every claim can be traced to evidence
    kind: str
    summary: str
    host: str = ""
    ip: str = ""
    user: str = ""
    data: dict = field(default_factory=dict)


@dataclass
class Evidence:
    """One input file: its hash, and how much of it was understood."""

    path: Path
    kind: str
    sha256: str
    lines: int
    unreadable: list[int]
    events: list[Event]


# A parser returns an Event, or None for a valid line that is not relevant.
# It raises ValueError for a line it cannot read.
LineParser = Callable[[str, str], Event | None]


def load(path: Path, kind: str, parser: LineParser) -> Evidence:
    raw = path.read_bytes()
    events: list[Event] = []
    unreadable: list[int] = []
    lines = raw.decode("utf-8", errors="replace").split("\n")
    total = 0
    for number, line in enumerate(lines, 1):
        line = line.rstrip("\r")
        if not line.strip():
            continue
        total += 1
        try:
            event = parser(line, f"{path.name}:{number}")
        except (ValueError, KeyError, TypeError, OverflowError):
            unreadable.append(number)
        else:
            if event:
                events.append(event)
    digest = hashlib.sha256(raw).hexdigest()
    return Evidence(path, kind, digest, total, unreadable, events)


# --- Linux auth.log -------------------------------------------------------

_SYSLOG = re.compile(
    r"(?P<time>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) "
    r"(?P<host>\S+) (?P<program>[\w./-]+)(?:\[\d+\])?: (?P<message>.*)"
)
_SSH = re.compile(
    r"(?P<result>Accepted|Failed) (?P<method>\S+) for (?:invalid user )?(?P<user>.*?) "
    r"from (?P<ip>[0-9a-fA-F.:]+) port \d+"
)
_SUDO = re.compile(r"\s*(?P<user>\S+) : .*?USER=(?P<target>\S+) ; COMMAND=(?P<command>.*)")
_NEW_USER = re.compile(r"new user: name=(?P<user>[^,\s]+)")
_GROUP = re.compile(r"add '(?P<user>[^']+)' to group '(?P<group>[^']+)'")


class AuthLog:
    """Parse auth.log, in the classic syslog or the ISO 8601 time format.

    Classic syslog lines have no year and no time zone, so the analyst must give
    both. A jump back of months means the log crossed New Year.
    """

    def __init__(self, year: int, zone: tzinfo):
        self.year = year
        self.zone = zone
        self._last: datetime | None = None

    def _time(self, text: str) -> datetime:
        if text[0].isdigit():
            parsed = datetime.fromisoformat(text)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=self.zone)
            return parsed.astimezone(UTC)
        parsed = datetime.strptime(f"{self.year} {text}", "%Y %b %d %H:%M:%S")
        if self._last and self._last - parsed > timedelta(days=180):
            self.year += 1
            parsed = parsed.replace(year=self.year)
        self._last = parsed
        return parsed.replace(tzinfo=self.zone).astimezone(UTC)

    def __call__(self, line: str, source: str) -> Event | None:
        match = _SYSLOG.fullmatch(line)
        if not match:
            raise ValueError("not a syslog line")
        time, host = self._time(match["time"]), match["host"]
        program, message = match["program"].rpartition("/")[2], match["message"]

        # Checking the program matters: a web request or a user name can contain
        # text that looks like an SSH message.
        if program.startswith("sshd") and (ssh := _SSH.match(message)):
            accepted = ssh["result"] == "Accepted"
            kind = "ssh_login" if accepted else "ssh_failure"
            verb = "logged in" if accepted else "failed to log in"
            summary = f"{ssh['user']} {verb} over SSH ({ssh['method']}) from {ssh['ip']}"
            return Event(time, source, kind, summary, host, ssh["ip"], ssh["user"])
        if program == "sudo" and (sudo := _SUDO.match(message)):
            summary = f"{sudo['user']} ran as {sudo['target']}: {sudo['command']}"
            data = {"command": sudo["command"]}
            return Event(time, source, "sudo", summary, host, "", sudo["user"], data)
        if program == "useradd" and (new := _NEW_USER.search(message)):
            summary = f"account {new['user']} created"
            return Event(time, source, "user_created", summary, host, "", new["user"])
        if program == "usermod" and (group := _GROUP.search(message)):
            summary = f"{group['user']} added to group {group['group']}"
            data = {"group": group["group"]}
            return Event(time, source, "group_added", summary, host, "", group["user"], data)
        return None


# --- nginx or Apache access log -------------------------------------------

_COMBINED = re.compile(
    r"(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "
    r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<agent>(?:[^"\\]|\\.)*)")?.*'
)


def access_log(line: str, source: str) -> Event:
    match = _COMBINED.fullmatch(line)
    if not match:
        raise ValueError("not a combined log line")
    time = datetime.strptime(match["time"], "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC)
    words = match["request"].split(" ")
    method, path = (words[0], words[1]) if len(words) >= 2 else ("?", match["request"])
    data = {
        "method": method,
        "path": path,
        "status": int(match["status"]),
        "agent": match["agent"] or "",
    }
    summary = f"{match['ip']} {method} {path} -> {match['status']}"
    return Event(time, source, "web_request", summary, "", match["ip"], "", data)


# --- Zeek conn.log in JSON format -----------------------------------------


def zeek_conn(line: str, source: str) -> Event:
    record = json.loads(line)
    time = datetime.fromtimestamp(float(record["ts"]), UTC)
    origin, target = record["id.orig_h"], record["id.resp_h"]
    port, sent = int(record["id.resp_p"]), int(record.get("orig_bytes") or 0)
    summary = f"{origin} connected to {target}:{port}, sent {sent:,} bytes"
    data = {"target": target, "port": port, "sent": sent}
    return Event(time, source, "connection", summary, origin, "", "", data)


def merge(evidence: Iterable[Evidence]) -> list[Event]:
    """Put every event in time order. The sort keeps file order for equal times."""
    return sorted((event for item in evidence for event in item.events), key=lambda e: e.time)
