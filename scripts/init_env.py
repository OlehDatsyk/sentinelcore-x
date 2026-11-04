"""Replace the SECRET_KEY placeholder in a newly created .env. Enable the local reset-code helper."""
from __future__ import annotations

import secrets
from pathlib import Path

path = Path(__file__).resolve().parent.parent / ".env"
text = path.read_text(encoding="utf-8")
text = text.replace("SECRET_KEY=replace-with-a-long-random-string", f"SECRET_KEY={secrets.token_urlsafe(48)}", 1)
text = text.replace("EXPOSE_RESET_TOKEN=false", "EXPOSE_RESET_TOKEN=true", 1)
path.write_text(text, encoding="utf-8")
