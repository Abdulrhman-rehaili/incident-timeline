# incident-timeline

A tool for the first hour of a Linux server investigation. It merges SSH and sudo logs, web access logs and Zeek network logs into one UTC timeline, follows the attacker through it, and writes an incident report.

See [the example report](example/report.md) for the result.

## Quick start

Needs Python 3.11 or newer.

```
pip install -e ".[dev]"
irtimeline --auth samples/auth.log --web samples/access.log --zeek samples/conn.log --year 2026 --timezone Europe/Berlin --out case
```

This writes `case/report.md` and `case/timeline.csv`. The exit code is 1 when an intrusion is found.

## The sample case

The three logs hold 116 events, and 64 of them belong to the attacker. The tool rebuilds this story:

| Time (UTC) | Finding | Technique |
|---|---|---|
| 01:40 | Web scan | T1595.002 |
| 01:45 | Possible web shell | T1505.003 |
| 02:00 | SSH brute force | T1110.001 |
| 02:01 | Login after brute force | T1078 |
| 02:03 | Tool downloaded | T1105 |
| 02:05 | Account created | T1136.001 |
| 02:06 | SSH key added | T1098.004 |
| 02:07 | Cron job changed | T1053.003 |
| 02:31 | Large upload | T1048 |
| 02:45 | History removed | T1070.003 |

## How it works

1. **Read.** Each log format becomes the same event record. The three samples store time in three ways: local time without a year, local time with an offset, and Unix time.
2. **Find clear attacks.** Brute force followed by a login, web scans, and scripts that run from an upload folder.
3. **Follow the attacker.** Start from those addresses, then add the accounts they logged in to, the accounts those accounts created, and the servers they downloaded tools from.
4. **Report.** Summary, findings, timeline, next steps, and the SHA-256 of each input file.

## Keeping false alarms low

An administrator uses `curl`, `crontab` and `useradd` every day. The tool only reports these when the account was under attacker control at that moment. The sample log has an administrator doing all of this, and none of it is in the report.

The same idea applies in other places:

- Uploads to a destination with no link to the attacker are listed with low severity.
- A script in an upload folder that many visitors use is treated as part of the site.
- When a compromised account logs in from a second address, the report lists it under "Needs a decision". It may be the owner or the attacker, and the logs cannot tell.

## Evidence handling

- Input files are only read, never changed, and the report records their hashes.
- Every row names the file and line it came from.
- Lines that cannot be read are counted and shown, so a gap is visible.
- Text from logs is cleaned before it goes into the report or the CSV, because attackers choose user names and paths.

## Limits

- An attacker with root can edit local logs. Compare with copies from a log server when you have them.
- Only commands run through `sudo` are visible. Work in a root shell needs auditd or EDR data.
- The limits, such as eight failed logins in ten minutes, are constants at the top of `analysis.py`. A slow attack can stay under them.
- The samples are synthetic.

## License

MIT
