"""Regenerate /sample_data from the synthetic generators. Run from the repository root."""
from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from app.services import sample_logs  # noqa: E402

BASE = datetime(2026, 10, 28, 6, 0, tzinfo=timezone.utc)
FILES = {
    "ssh_auth.log": sample_logs.ssh_auth_log(BASE),
    "nginx_access.log": sample_logs.nginx_access_log(BASE),
    "firewall.csv": sample_logs.firewall_csv(BASE),
    "windows_security.json": sample_logs.windows_security_json(BASE),
    "security_alerts_cef.txt": sample_logs.cef_log(BASE),
}

target = ROOT / "sample_data"
target.mkdir(exist_ok=True)
for name, content in FILES.items():
    (target / name).write_text(content, encoding="utf-8", newline="\n")
    print(f"wrote sample_data/{name} ({len(content):,} bytes)")
