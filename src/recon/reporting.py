"""Report saving utilities for TXT and JSON output inside reports/."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any

DEFAULT_REPORTS_DIR = Path("reports")
SUPPORTED_FORMATS = ("txt", "json")
_UNSAFE_CHARS_RE = re.compile(r"[^A-Za-z0-9_-]+")


def _sanitize_name(value: str) -> str:
    """Convert a target or operation string into a safe filename segment."""
    cleaned = _UNSAFE_CHARS_RE.sub("_", value.strip()).strip("_")
    return cleaned or "target"


def save_report(
    operation: str,
    target: str,
    text_report: str,
    results: list[Any],
    fmt: str,
    reports_dir: Path | str = DEFAULT_REPORTS_DIR,
) -> Path:
    """Save a scan report as TXT or JSON into reports_dir and return the file path."""
    normalized_fmt = fmt.lower().strip()
    if normalized_fmt not in SUPPORTED_FORMATS:
        raise ValueError(
            f"Unsupported report format '{fmt}'. Choose from: {', '.join(SUPPORTED_FORMATS)}."
        )

    out_dir = Path(reports_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    now = datetime.now(timezone.utc)
    timestamp_slug = now.strftime("%Y%m%d_%H%M%S")
    filename = f"{_sanitize_name(operation)}_{_sanitize_name(target)}_{timestamp_slug}.{normalized_fmt}"
    output_path = out_dir / filename

    if normalized_fmt == "txt":
        output_path.write_text(text_report.rstrip() + "\n", encoding="utf-8")
    else:
        payload = {
            "operation": operation,
            "target": target,
            "timestamp_utc": now.isoformat(),
            "count": len(results),
            "results": results,
        }
        output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    return output_path
