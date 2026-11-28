"""Small local audit log with a deliberately closed, non-secret event shape."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import ensure_dirs, paths


def append_tool_event(
    tool: str,
    *,
    ok: bool,
    error_code: Any,
    duration_ms: int,
    execution_mode: str = "build",
    command_success: Any = None,
    status: Any = None,
    exit_code: Any = None,
    timed_out: Any = None,
    truncated: Any = None,
    model_text_bytes: Any = None,
    structured_content_bytes: Any = None,
    mcp_result_bytes: Any = None,
) -> None:
    def normalized_bytes(value: Any) -> int | None:
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return value
        return None

    event = {
        "timestamp": datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z"),
        "tool": str(tool),
        "ok": bool(ok),
        "error_code": str(error_code) if error_code else None,
        "duration_ms": int(duration_ms),
        "execution_mode": str(execution_mode),
        "command_success": (
            command_success if isinstance(command_success, bool) else None
        ),
        "status": status[:64] if isinstance(status, str) else None,
        "exit_code": (
            exit_code
            if isinstance(exit_code, int) and not isinstance(exit_code, bool)
            else None
        ),
        "timed_out": timed_out if isinstance(timed_out, bool) else None,
        "truncated": truncated if isinstance(truncated, bool) else None,
        "model_text_bytes": normalized_bytes(model_text_bytes),
        "structured_content_bytes": normalized_bytes(structured_content_bytes),
        "mcp_result_bytes": normalized_bytes(mcp_result_bytes),
    }
    try:
        selected = ensure_dirs(paths())
        with selected.audit_log.open("a", encoding="utf-8") as handle:
            handle.write(
                json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n"
            )
        if os.name != "nt":
            selected.audit_log.chmod(0o600)
    except OSError:
        # Auditing must not make a coding tool unavailable.
        return


def read_recent_events(
    path: Path | None = None, *, limit: int = 100
) -> list[dict[str, Any]]:
    selected = path or paths().audit_log
    wanted = max(1, limit)
    events_reversed: list[dict[str, Any]] = []
    pending = b""
    try:
        with selected.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            position = handle.tell()
            while position > 0 and len(events_reversed) < wanted:
                read_size = min(64 * 1024, position)
                position -= read_size
                handle.seek(position)
                block = handle.read(read_size) + pending
                parts = block.split(b"\n")
                if position > 0:
                    pending = parts[0]
                    complete_lines = parts[1:]
                else:
                    pending = b""
                    complete_lines = parts

                for line in reversed(complete_lines):
                    if not line:
                        continue
                    try:
                        item = json.loads(line)
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        continue
                    if isinstance(item, dict):
                        events_reversed.append(item)
                        if len(events_reversed) >= wanted:
                            break
    except OSError:
        return []
    events_reversed.reverse()
    return events_reversed
