"""Small helpers shared by routers."""
from __future__ import annotations

import csv
import io
from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .models import utcnow

RANGES = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}


def paginate(db: Session, query, page: int, page_size: int, unique: bool = False) -> tuple[list, int]:
    total = db.scalar(select(func.count()).select_from(query.order_by(None).subquery())) or 0
    result = db.scalars(query.offset((page - 1) * page_size).limit(page_size))
    return list(result.unique().all() if unique else result.all()), total


def like_pattern(term: str) -> str:
    """Escape LIKE wildcards in user input. Use with `escape='\\\\'`."""
    return "%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def csv_safe(value: object) -> str:
    """Stop spreadsheet formula injection: log data is attacker-influenced."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def to_csv(header: list[str], rows: list[list[object]]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(header)
    writer.writerows([[csv_safe(cell) for cell in row] for row in rows])
    return buffer.getvalue()


def range_start(value: str):
    if value not in RANGES:
        raise HTTPException(status_code=422, detail="Range must be one of 24h, 7d, 30d.")
    return utcnow() - RANGES[value]


def owned_or_404(db: Session, model, object_id: str, workspace_id: str, label: str = "Record"):
    """Fetch a row within the caller's workspace. Another tenant's row is reported as missing."""
    row = db.scalar(select(model).where(model.id == object_id, model.workspace_id == workspace_id))
    if row is None:
        raise HTTPException(status_code=404, detail=f"{label} not found.")
    return row
