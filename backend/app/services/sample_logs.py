"""Generators for synthetic sample logs. All addresses are on RFC 5737 or RFC 1918 ranges.

`scripts/generate_sample_logs.py` writes these to /sample_data, and the demo seed uses one too.
"""
from __future__ import annotations

import csv
import io
import json
import random
from datetime import datetime, timedelta

SSH_ATTACKER = "203.0.113.45"
SPRAY_SOURCE = "198.51.100.23"
WEB_PROBE = "192.0.2.77"
SCANNER = "198.51.100.88"
USERS = ["root", "admin", "oracle", "postgres", "ubuntu", "deploy", "test", "git", "backup"]


def _syslog_stamp(when: datetime) -> str:
    return f"{when:%b} {when.day:>2} {when:%H:%M:%S}"


def ssh_auth_log(base: datetime, seed: int = 7) -> str:
    rng = random.Random(seed)  # nosec B311 - reproducible sample data, not security-sensitive
    lines: list[str] = []
    stamp = base
    def line(text: str) -> None:
        lines.append(f"{_syslog_stamp(stamp)} bastion-01 {text}")

    for _ in range(40):
        stamp += timedelta(minutes=rng.randint(2, 9))
        line(f"sshd[{rng.randint(1000, 9999)}]: Accepted publickey for deploy from 10.20.4.{rng.randint(10, 40)} port {rng.randint(40000, 60000)} ssh2")
        line(f"sshd[{rng.randint(1000, 9999)}]: pam_unix(sshd:session): session opened for user deploy by (uid=0)")
    stamp += timedelta(minutes=5)
    for _ in range(64):
        stamp += timedelta(seconds=rng.randint(3, 12))
        line(f"sshd[{rng.randint(1000, 9999)}]: Failed password for root from {SSH_ATTACKER} port {rng.randint(40000, 60000)} ssh2")
    stamp += timedelta(seconds=20)
    line(f"sshd[4411]: Accepted password for svc_backup from {SSH_ATTACKER} port 52211 ssh2")
    stamp += timedelta(minutes=2)
    line("sudo:  svc_backup : TTY=pts/1 ; PWD=/home/svc_backup ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow")
    stamp += timedelta(minutes=8)
    for user in USERS:
        for _ in range(3):
            stamp += timedelta(seconds=rng.randint(10, 40))
            line(f"sshd[{rng.randint(1000, 9999)}]: Failed password for invalid user {user} from {SPRAY_SOURCE} port {rng.randint(40000, 60000)} ssh2")
    stamp += timedelta(minutes=3)
    for _ in range(4):
        stamp += timedelta(minutes=4)
        line("sudo:  alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx")
    return "\n".join(lines) + "\n"


def nginx_access_log(base: datetime, seed: int = 11) -> str:
    rng = random.Random(seed)  # nosec B311
    pages = ["/", "/products", "/about", "/static/app.js", "/static/app.css", "/api/v1/items", "/contact"]
    agents = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5)", "curl/8.5.0"]
    rows: list[tuple[datetime, str]] = []
    def add(ts: datetime, ip: str, path: str, status: int, method: str = "GET") -> None:
        stamp = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
        rows.append((ts, f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} {rng.randint(120, 9000)} "-" "{rng.choice(agents)}"'))

    for index in range(320):
        add(base + timedelta(seconds=index * 25), f"10.20.8.{rng.randint(2, 60)}", rng.choice(pages), rng.choice([200, 200, 200, 200, 304, 404]))
    probes = ["/search?q=1%27%20UNION%20SELECT%20username,password%20FROM%20users--", "/products?id=1%27%20OR%20%271%27=%271", "/download?file=../../../../etc/passwd",
              "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "/.env", "/.git/config", "/wp-config.php", "/cgi-bin/test;cat%20/etc/passwd"]
    for index, path in enumerate(probes * 2):
        add(base + timedelta(minutes=45, seconds=index * 11), WEB_PROBE, path, rng.choice([403, 404, 404, 500]))
    for index in range(26):
        add(base + timedelta(minutes=70, seconds=index * 9), SPRAY_SOURCE, "/admin/login", 401, "POST")
    rows.sort(key=lambda row: row[0])
    return "\n".join(text for _, text in rows) + "\n"


def firewall_csv(base: datetime, seed: int = 13) -> str:
    rng = random.Random(seed)  # nosec B311
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "action", "rule_name"])
    rows = []
    for index in range(180):
        rows.append((base + timedelta(seconds=index * 40), f"10.20.{rng.randint(1, 9)}.{rng.randint(2, 200)}", f"192.0.2.{rng.randint(1, 50)}",
                     rng.randint(40000, 60000), rng.choice([443, 443, 443, 80, 53]), "TCP", "ALLOW", "outbound-web"))
    for index, port in enumerate([21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200]):
        rows.append((base + timedelta(minutes=30, seconds=index * 6), SCANNER, "10.20.1.5", rng.randint(40000, 60000), port, "TCP", "DENY", "perimeter-default-deny"))
    rows.sort(key=lambda row: row[0])
    for row in rows:
        writer.writerow([row[0].strftime("%Y-%m-%dT%H:%M:%SZ"), *row[1:]])
    return buffer.getvalue()


def windows_security_json(base: datetime, seed: int = 17) -> str:
    rng = random.Random(seed)  # nosec B311
    events = []
    def add(ts: datetime, event_id: int, user: str, ip: str, message: str, level: str = "Information") -> None:
        events.append({"TimeCreated": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "EventID": event_id, "Computer": "DC-01.corp.example", "Level": level,
                       "EventData": {"TargetUserName": user, "IpAddress": ip, "LogonType": 3}, "Message": message})

    for index in range(50):
        add(base + timedelta(minutes=index * 3), 4624, rng.choice(["alice", "bob", "carol"]), f"10.20.3.{rng.randint(2, 90)}", "An account was successfully logged on.")
    for index in range(22):
        add(base + timedelta(minutes=170, seconds=index * 15), 4625, "administrator", "10.20.3.77", "An account failed to log on.", "Warning")
    add(base + timedelta(minutes=177), 4624, "administrator", "10.20.3.77", "An account was successfully logged on.")
    add(base + timedelta(minutes=179), 4672, "administrator", "10.20.3.77", "Special privileges assigned to new logon.")
    add(base + timedelta(minutes=183), 4732, "administrator", "10.20.3.77", "A member was added to a security-enabled local group.", "Warning")
    return json.dumps({"Events": events}, indent=1) + "\n"


def cef_log(base: datetime) -> str:
    entries = [
        (0, "IDS", "2001219", "Possible SSH scan", 5, "src=198.51.100.88 dst=10.20.1.5 dpt=22"),
        (2, "IDS", "2013028", "Suspicious outbound user agent", 4, "src=10.20.6.14 dst=192.0.2.14 dpt=443"),
        (5, "EDR", "M-1001", "Trojan quarantined on host", 8, "src=10.20.6.14 duser=carol fname=invoice_tool.exe"),
        (9, "IDS", "2024897", "Possible command and control beacon", 9, "src=10.20.6.14 dst=192.0.2.14 dpt=8443"),
        (12, "WAF", "942100", "SQL injection attack detected", 7, "src=192.0.2.77 dst=10.20.2.9 dpt=443"),
    ]
    lines = []
    for minutes, product, signature, name, severity, extension in entries:
        stamp = _syslog_stamp(base + timedelta(minutes=minutes))
        lines.append(f"{stamp} sensor-02 CEF:0|SentinelSample|{product}|1.0|{signature}|{name}|{severity}|{extension}")
    return "\n".join(lines) + "\n"
