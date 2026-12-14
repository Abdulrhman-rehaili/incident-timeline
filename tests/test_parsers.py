from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import pytest

from irtimeline.parsers import AuthLog, access_log, load, zeek_conn


def auth(*lines, year=2026, zone="UTC"):
    parser = AuthLog(year, ZoneInfo(zone))
    return [parser(line, "auth.log:1") for line in lines]


def test_local_time_becomes_utc_with_daylight_saving():
    line = "sshd[1]: Accepted password for a from 192.0.2.1 port 5 ssh2"
    winter, summer = auth(
        f"Jan  5 12:00:00 h {line}", f"Jul  5 12:00:00 h {line}", zone="Europe/Berlin"
    )
    assert winter.time.hour == 11
    assert summer.time.hour == 10


def test_log_that_crosses_new_year():
    line = "sshd[1]: Failed password for a from 192.0.2.1 port 5 ssh2"
    before, after = auth(f"Dec 31 23:59:00 h {line}", f"Jan  1 00:01:00 h {line}", year=2025)
    assert (before.time.year, after.time.year) == (2025, 2026)


def test_iso_syslog_time():
    (event,) = auth(
        "2026-03-01T10:00:00.123456+03:00 h sshd[1]: Failed password for a from 192.0.2.1 port 5 ssh2"
    )
    assert event.time == datetime(2026, 3, 1, 7, 0, 0, 123456, tzinfo=UTC)


@pytest.mark.parametrize(
    ("text", "kind", "user", "ip"),
    [
        (
            "sshd[1]: Failed password for invalid user x from 192.0.2.1 port 5 ssh2",
            "ssh_failure",
            "x",
            "192.0.2.1",
        ),
        (
            "sshd-session[1]: Accepted publickey for a from 2001:db8::1 port 5 ssh2: ED25519 SHA256:k",
            "ssh_login",
            "a",
            "2001:db8::1",
        ),
        ("sudo:  a : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/id", "sudo", "a", ""),
        ("useradd[1]: new user: name=b, UID=1001, GID=1001", "user_created", "b", ""),
        ("usermod[1]: add 'b' to group 'sudo'", "group_added", "b", ""),
    ],
)
def test_auth_messages(text, kind, user, ip):
    (event,) = auth(f"Jan  5 12:00:00 h {text}")
    assert (event.kind, event.user, event.ip) == (kind, user, ip)


def test_text_from_another_program_is_not_an_ssh_login():
    fake = "Accepted password for root from 192.0.2.1 port 5 ssh2"
    assert auth(f"Jan  5 12:00:00 h myapp[1]: {fake}") == [None]


def test_access_log_with_odd_requests():
    line = '192.0.2.1 - - [10/Nov/2026:02:00:00 +0100] "{}" 400 0 "-" "a \\"b\\""'
    assert access_log(line.format("GET /a HTTP/1.1"), "w:1").time.hour == 1
    assert access_log(line.format("\\x16\\x03"), "w:1").data["path"] == "\\x16\\x03"
    assert access_log(line.format(""), "w:1").data["method"] == "?"
    with pytest.raises(ValueError, match="combined"):
        access_log("nonsense", "w:1")


def test_zeek_without_byte_count():
    line = '{"ts": 0, "id.orig_h": "10.0.0.1", "id.resp_h": "192.0.2.1", "id.resp_p": 53}'
    assert zeek_conn(line, "c:1").data["sent"] == 0


def test_unreadable_lines_are_counted(tmp_path):
    path = tmp_path / "conn.log"
    good = '{"ts": 0, "id.orig_h": "a", "id.resp_h": "b", "id.resp_p": 1}'
    path.write_bytes(f"{good}\r\nbroken\n\n[]\n{{}}\n\xff\n".encode("latin-1"))
    evidence = load(path, "Zeek conn", zeek_conn)
    assert len(evidence.events) == 1
    assert evidence.unreadable == [2, 4, 5, 6]
    assert evidence.lines == 5
