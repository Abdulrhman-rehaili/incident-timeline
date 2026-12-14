"""Find attacker activity in the timeline and work out how far it reached."""

from __future__ import annotations

import functools
import ipaddress
import operator
import re
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import unquote

from .parsers import Event

FAILED_LOGINS, LOGIN_WINDOW = 8, timedelta(minutes=10)
NOT_FOUND, SCAN_WINDOW = 15, timedelta(minutes=5)
LARGE_UPLOAD = 100 * 1024 * 1024
SHELL_VISITORS = 2  # a script that many clients use is probably part of the site

_SCANNERS = re.compile(
    r"nikto|sqlmap|gobuster|dirbuster|feroxbuster|wpscan|nuclei|masscan", re.IGNORECASE
)
_UPLOADED_SCRIPT = re.compile(
    r"/(?:uploads?|images|media|tmp)/(?:[^?]*/)?[^/?]+\.(?:php\d?|phtml|phar|jspx?|aspx?)"
    r"(?:[/?]|$)",
    re.IGNORECASE,
)

# What a root command tells us. One command can match several lines.
_COMMANDS = [
    ("Tool downloaded", "T1105", r"\b(?:curl|wget)\b.*\b(?:https?|ftp)://"),
    ("SSH key added", "T1098.004", r"authorized_keys"),
    ("Cron job changed", "T1053.003", r"\bcrontab\b(?!.*\s-l\b)|/etc/cron|/var/spool/cron"),
    (
        "History or logs removed",
        "T1070.003",
        r"history -c|\b(?:rm|shred|truncate)\b.*(?:_history|/var/log/)",
    ),
]


@dataclass
class Finding:
    title: str
    technique: str
    severity: str
    events: list[Event]
    detail: str
    ips: set[str] = field(default_factory=set)
    users: set[str] = field(default_factory=set)

    @property
    def time(self) -> datetime:
        return self.events[0].time


@dataclass
class Incident:
    findings: list[Finding]
    timeline: list[Event]  # only events linked to the attacker
    attacker_ips: set[str]
    compromised: dict[str, datetime]  # account and when the attacker first had it
    created: set[str]
    servers: set[str]  # where the attacker downloaded tools from
    review: list[str]
    event_count: int = 0

    @property
    def hosts(self) -> list[str]:
        # Connections name the host by address, so leave those out here.
        return sorted({e.host for e in self.timeline if e.host and e.kind != "connection"})


def is_internal(address: str) -> bool:
    """True for addresses used inside a network (RFC 1918, loopback, link-local, ULA)."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local:
        return True
    blocks = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
    return any(ip in ipaddress.ip_network(block) for block in blocks)


def _bursts(events: list[Event], size: int, window: timedelta) -> Iterator[list[Event]]:
    """Yield groups of at least ``size`` events where each run fits the window rate."""
    start = 0
    burst: list[Event] = []
    for end, event in enumerate(events):
        while event.time - events[start].time > window:
            start += 1
        if end - start + 1 >= size:
            burst = burst + [event] if burst else events[start : end + 1]
        elif burst:
            yield burst
            burst = []
    if burst:
        yield burst


def _by_ip(events: list[Event], kind: str) -> dict[str, list[Event]]:
    groups: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.kind == kind:
            groups[event.ip].append(event)
    return groups


def _script_path(event: Event) -> str:
    # The path is decoded first, so %2e%70hp does not hide the extension.
    return unquote(event.data["path"]).split("?")[0]


def find_web_attacks(events: list[Event]) -> Iterator[Finding]:
    visitors: dict[str, set[str]] = defaultdict(set)
    for event in events:
        if event.kind == "web_request" and event.data["status"] == 200:
            visitors[_script_path(event)].add(event.ip)

    for ip, requests in _by_ip(events, "web_request").items():
        missing = [event for event in requests if event.data["status"] == 404]
        bursts = list(_bursts(missing, NOT_FOUND, SCAN_WINDOW))
        tools = [event for event in requests if _SCANNERS.search(event.data["agent"])]
        if bursts or tools:
            hits = sorted(
                {id(e): e for e in [*tools, *functools.reduce(operator.iadd, bursts, [])]}.values(),
                key=_when,
            )
            reason = "scanner user agent" if tools else "many missing pages"
            detail = f"{len(hits)} requests from {ip} ({reason})"
            yield Finding("Web scan", "T1595.002", "low", hits, detail, {ip})

        shells = [
            event
            for event in requests
            if event.data["status"] == 200
            and _UPLOADED_SCRIPT.search(_script_path(event))
            and len(visitors[_script_path(event)]) <= SHELL_VISITORS
        ]
        if shells:
            paths = sorted({_script_path(event) for event in shells})
            detail = f"{ip} ran {', '.join(paths)} ({len(shells)} requests)"
            yield Finding("Possible web shell", "T1505.003", "high", shells, detail, {ip})


def find_login_attacks(events: list[Event]) -> Iterator[Finding]:
    logins = _by_ip(events, "ssh_login")
    for ip, failures in _by_ip(events, "ssh_failure").items():
        bursts = list(_bursts(failures, FAILED_LOGINS, LOGIN_WINDOW))
        for burst in bursts:
            names = sorted({event.user for event in burst})
            detail = f"{len(burst)} failures from {ip} for {len(names)} account(s)"
            yield Finding("SSH brute force", "T1110.001", "medium", burst, detail, {ip})
        if not bursts:
            continue
        # The first moment the burst was long enough to be an attack.
        alarm = bursts[0][FAILED_LOGINS - 1].time
        for login in logins.get(ip, []):
            if login.time >= alarm:
                yield Finding(
                    "Login after brute force",
                    "T1078",
                    "critical",
                    [login],
                    login.summary,
                    {ip},
                    {login.user},
                )
                break


def find_host_changes(events: list[Event], suspects: dict[str, datetime]) -> Iterator[Finding]:
    """Look at privileged actions, but only by accounts the attacker controls.

    Administrators run the same commands every day. Without the link to an
    attacker these would be noise.
    """
    for event in events:
        if event.kind != "sudo" or event.time < suspects.get(event.user, _NEVER):
            continue
        for title, technique, pattern in _COMMANDS:
            if re.search(pattern, event.data["command"]):
                yield Finding(title, technique, "high", [event], event.summary, set(), {event.user})


def find_uploads(events: list[Event], start: datetime, hostile: set[str]) -> Iterator[Finding]:
    """Total the traffic per destination after the breach.

    Backups and cloud sync also send a lot, so only a destination the attacker
    is known to use counts as theft. Others are listed with low severity.
    """
    totals: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in events:
        if event.kind != "connection" or event.time < start:
            continue
        if is_internal(event.host) and not is_internal(event.data["target"]):
            totals[event.host, event.data["target"]].append(event)
    for (host, target), group in totals.items():
        sent = sum(event.data["sent"] for event in group)
        if sent >= LARGE_UPLOAD:
            main = [event for event in group if event.data["sent"] * 10 >= sent]
            detail = f"{host} sent {sent / 1024 / 1024:,.0f} MB to {target}"
            if target in hostile:
                yield Finding("Large upload", "T1048", "high", main or group, detail, {target})
            else:
                detail += ", no known link to the attacker"
                yield Finding(
                    "Large upload to check", "T1048", "low", main or group, detail, {target}
                )


_NEVER = datetime.max.replace(tzinfo=UTC)


def _when(event: Event) -> datetime:
    return event.time


def _created_by(event: Event, events: list[Event], suspects: dict[str, datetime]) -> str | None:
    """Return the suspect whose sudo command made this account, if there is one."""
    for other in events:
        gap = event.time - other.time
        if (
            other.kind == "sudo"
            and other.host == event.host
            and timedelta(0) <= gap <= timedelta(seconds=10)
            and other.time >= suspects.get(other.user, _NEVER)
            and re.search(
                rf"\b(?:useradd|adduser)\b.*\b{re.escape(event.user)}\b", other.data["command"]
            )
        ):
            return other.user
    return None


def investigate(events: list[Event]) -> Incident:
    """Start from clear attacks, then follow the accounts and addresses outward."""
    findings = [*find_web_attacks(events), *find_login_attacks(events)]
    serious = [finding for finding in findings if finding.severity in {"high", "critical"}]
    attacker_ips = set().union(*(finding.ips for finding in serious)) if serious else set()

    compromised: dict[str, datetime] = {}
    created: set[str] = set()
    for event in events:  # in time order, so each step can build on the one before
        if event.kind == "ssh_login" and event.ip in attacker_ips:
            entry = min((f.time for f in serious if event.ip in f.ips), default=event.time)
            if event.time >= entry:
                compromised.setdefault(event.user, event.time)
        elif event.kind == "user_created":
            maker = _created_by(event, events, compromised)
            if maker:
                compromised.setdefault(event.user, event.time)
                created.add(event.user)
                detail = f"{event.summary} by {maker} on {event.host}"
                findings.append(
                    Finding(
                        "Account created", "T1136.001", "high", [event], detail, set(), {event.user}
                    )
                )
    findings += find_host_changes(events, compromised)
    servers = {
        address
        for finding in findings
        if finding.title == "Tool downloaded"
        for address in re.findall(r"://(\d+(?:\.\d+){3})\b", finding.events[0].data["command"])
        if not is_internal(address)
    }

    if serious:
        breach = min(finding.time for finding in serious)
        findings += find_uploads(events, breach, attacker_ips | servers)
    findings.sort(key=lambda finding: finding.time)

    linked = {id(event) for finding in serious for event in finding.events}
    for finding in findings:
        if finding.severity != "low" or finding.ips & attacker_ips:
            linked.update(id(event) for event in finding.events)
    timeline = [
        event
        for event in events
        if id(event) in linked
        or (event.ip and event.ip in attacker_ips)
        or (event.user and not event.ip and event.time >= compromised.get(event.user, _NEVER))
    ]
    return Incident(
        findings,
        timeline,
        attacker_ips,
        compromised,
        created,
        servers,
        _to_review(events, attacker_ips, compromised),
        len(events),
    )


def _to_review(
    events: list[Event], attacker_ips: set[str], compromised: dict[str, datetime]
) -> list[str]:
    """Logins to a compromised account from elsewhere: the owner, or a second address?"""
    notes = {}
    for event in events:
        if (
            event.kind == "ssh_login"
            and event.ip not in attacker_ips
            and event.time >= compromised.get(event.user, _NEVER)
        ):
            notes.setdefault((event.user, event.ip), event)
    return [
        f"{user} also logged in from {ip} after the compromise ({event.source})"
        for (user, ip), event in notes.items()
    ]
