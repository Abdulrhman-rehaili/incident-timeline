"""Write the incident report and the timeline."""

from __future__ import annotations

import csv
import io
from datetime import datetime

from .analysis import Incident
from .parsers import Event, Evidence

_FORMAT = "%Y-%m-%d %H:%M:%S"
_MAX_ROWS = 60


def _code(value: str) -> str:
    """Quote log text. Attackers choose user names, paths and user agents."""
    cleaned = "".join(char if char.isprintable() else "?" for char in value)
    return "`" + cleaned.replace("`", "'").replace("|", "\\|") + "`"


def _condense(events: list[Event]) -> list[tuple[str, str, str]]:
    """Fold runs of similar events into one row, so a scan does not bury the story."""
    rows: list[tuple[str, str, str]] = []
    index = 0
    while index < len(events):
        first = events[index]
        end = index + 1
        if first.kind in {"ssh_failure", "web_request"}:
            key = (first.kind, first.ip, first.data.get("status"))
            while end < len(events) and key == (
                events[end].kind,
                events[end].ip,
                events[end].data.get("status"),
            ):
                end += 1
        count = end - index
        if count > 2:
            what = "failed SSH logins" if first.kind == "ssh_failure" else "web requests"
            status = f" with status {first.data['status']}" if "status" in first.data else ""
            summary = (
                f"{count} {what} from {first.ip}{status}, until {events[end - 1].time:%H:%M:%S}"
            )
            rows.append((first.time.strftime(_FORMAT), summary, f"{first.source} and later"))
            index = end
        else:
            rows.append((first.time.strftime(_FORMAT), first.summary, first.source))
            index += 1
    return rows


def _actions(incident: Incident) -> list[str]:
    titles = {finding.title for finding in incident.findings}
    steps = []
    if incident.hosts:
        steps.append(f"Isolate {', '.join(incident.hosts)} and take a disk and memory image first.")
    if incident.attacker_ips:
        steps.append(
            "Block the attacker and tool server addresses and search other systems for them."
        )
    owned = sorted(set(incident.compromised) - incident.created)
    if owned:
        steps.append(
            f"Disable {', '.join(owned)}, then change passwords and keys everywhere they work."
        )
    if incident.created:
        steps.append(
            f"Remove the accounts the attacker made: {', '.join(sorted(incident.created))}."
        )
    if "SSH key added" in titles:
        steps.append("Check every authorized_keys file on the host against known keys.")
    if "Cron job changed" in titles:
        steps.append("Review crontabs and /etc/cron* for jobs that were added.")
    if "Possible web shell" in titles:
        steps.append("Preserve and remove the uploaded script, and fix the upload that allowed it.")
    if "Large upload" in titles:
        steps.append(
            "Find out what data left, and involve legal or privacy staff if it was personal."
        )
    if steps:
        steps.append(
            "Rebuild the host from a trusted image. Cleaning a rooted host is not reliable."
        )
    return steps


def _duration(start: datetime, end: datetime) -> str:
    minutes = int((end - start).total_seconds() // 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min" if hours else f"{minutes} min"


def to_markdown(incident: Incident, evidence: list[Evidence]) -> str:
    lines = ["# Incident report", "", "All times are UTC.", "", "## Summary", ""]
    if incident.timeline and incident.attacker_ips:
        start, end = incident.timeline[0].time, incident.timeline[-1].time
        lines += [
            f"- Attacker activity: {start:{_FORMAT}} to {end:{_FORMAT}} ({_duration(start, end)})",
            f"- Attacker addresses: {', '.join(map(_code, sorted(incident.attacker_ips)))}",
            f"- Hosts: {', '.join(map(_code, incident.hosts)) or 'none identified'}",
        ]
        if incident.servers:
            lines.append(f"- Tool servers: {', '.join(map(_code, sorted(incident.servers)))}")
        for user, when in incident.compromised.items():
            how = "created by the attacker" if user in incident.created else "compromised"
            lines.append(f"- Account {_code(user)}: {how} at {when:{_FORMAT}}")
        lines.append(
            f"- {len(incident.timeline)} of {incident.event_count} events are linked to the attacker"
        )
    else:
        lines.append("No confirmed intrusion was found in these logs.")

    lines += ["", "## Findings", ""]
    if incident.findings:
        lines += ["| Time | Severity | Finding | Technique | Detail | Evidence |"]
        lines += ["|---|---|---|---|---|---|"]
        for finding in incident.findings:
            cells = [
                finding.time.strftime(_FORMAT),
                finding.severity,
                finding.title,
                finding.technique,
                _code(finding.detail),
                finding.events[0].source,
            ]
            lines.append("| " + " | ".join(cells) + " |")
    else:
        lines.append("None.")

    if incident.review:
        lines += ["", "## Needs a decision", ""]
        lines += [f"- {_code(note)}" for note in incident.review]

    rows = _condense(incident.timeline)
    if rows:
        lines += ["", "## Timeline", "", "| Time | Event | Evidence |", "|---|---|---|"]
        lines += [
            f"| {time} | {_code(text)} | {source} |" for time, text, source in rows[:_MAX_ROWS]
        ]
        if len(rows) > _MAX_ROWS:
            lines += ["", f"{len(rows) - _MAX_ROWS} more rows are in timeline.csv."]

    steps = _actions(incident)
    if steps:
        lines += ["", "## Next steps", ""]
        lines += [f"{number}. {step}" for number, step in enumerate(steps, 1)]

    lines += ["", "## Evidence", "", "| File | Type | Lines | Unreadable | SHA-256 |"]
    lines += ["|---|---|---|---|---|"]
    for item in evidence:
        lines.append(
            f"| {item.path.name} | {item.kind} | {item.lines} | {len(item.unreadable)} "
            f"| `{item.sha256}` |"
        )
    return "\n".join(lines) + "\n"


def _cell(value: str) -> str:
    """Stop a spreadsheet from running log text as a formula."""
    cleaned = "".join(char if char.isprintable() else "?" for char in value)
    return "'" + cleaned if cleaned.startswith(("=", "+", "-", "@")) else cleaned


def to_csv(events: list[Event], linked: list[Event]) -> str:
    marked = {id(event) for event in linked}
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["time_utc", "attacker", "kind", "host", "ip", "user", "summary", "evidence"])
    for event in events:
        fields = [event.kind, event.host, event.ip, event.user, event.summary, event.source]
        flag = "yes" if id(event) in marked else ""
        writer.writerow([event.time.strftime(_FORMAT), flag, *map(_cell, fields)])
    return buffer.getvalue()
