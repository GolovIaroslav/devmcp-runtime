"""Interactive, per-request OS-owner confirmation for Antigravity host access.

No model-supplied token, configuration switch, environment flag, or prior
authorization grants this permission. The local polkit policy MUST use
auth_self (not auth_self_keep) with no implicit allow; otherwise deny.
"""

from __future__ import annotations

import hashlib
import os
import stat
import subprocess
import threading
from pathlib import Path

ACTION = "io.github.devmcp_runtime.antigravity.host"
_LOCK = threading.Lock()


def _trusted_pkcheck() -> str | None:
    path = Path("/usr/bin/pkcheck")
    try:
        # DevMCP can run in a rootless UID namespace: host root appears as
        # overflow UID 65534 when uid_map contains only the current user.
        mapping = Path("/proc/self/uid_map").read_text()
        root_unmapped = not any(
            int(fields[0]) <= 0 < int(fields[0]) + int(fields[2])
            for line in mapping.splitlines()
            if len(fields := line.split()) == 3
        )
        accepted_owners = {0, 65534} if root_unmapped else {0}
        for item in (path.parent, path):
            st = item.stat()
            if (
                item.is_symlink()
                or st.st_uid not in accepted_owners
                or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
                or os.access(item, os.W_OK)
            ):
                return None
        if not path.is_file() or not os.access(path, os.X_OK):
            return None
    except (OSError, ValueError):
        return None
    return str(path)


def _subject_identity() -> str | None:
    """Use all three polkit process coordinates to prevent PID reuse."""
    if os.name != "posix" or not Path("/proc/self/stat").is_file():
        return None
    try:
        fields = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()
        start = int(fields[19])  # Linux field 22, offset from field 3
        if start <= 0:
            return None
        return f"{os.getpid()},{start},{os.getuid()}"
    except (OSError, IndexError, ValueError):
        return None


def _check(argv: list[str]) -> int:
    # Prevent service/environment injection of a fake system bus or library.
    deny = {
        "DBUS_SYSTEM_BUS_ADDRESS",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "GCONV_PATH",
        "PYTHONPATH",
        "PYTHONHOME",
    }
    env = {k: v for k, v in os.environ.items() if k not in deny}
    try:
        result = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            timeout=60,
            check=False,
        )
        return result.returncode
    except (OSError, subprocess.TimeoutExpired):
        return 127


def authorize_host(
    *,
    principal: str | None,
    context_id: str | None,
    selected_root: Path,
    prompt: str,
    mode: str,
    guidance_step: bool,
    guidance_session: bool,
    timeout_seconds: int,
    retry_transient: bool,
) -> bool:
    """Require a *fresh* interactive OS authentication for exact invocation."""
    if not isinstance(principal, str) or not (
        (
            principal.startswith("oauth-client:")
            and len(principal) > len("oauth-client:")
        )
        or (principal.startswith("bearer:") and len(principal) == len("bearer:") + 64)
    ):
        return False
    if len(principal) > 256 or any(ord(ch) < 32 or ord(ch) > 126 for ch in principal):
        return False
    if not isinstance(context_id, str) or not context_id.startswith("ctx_"):
        return False
    if mode not in {"workspace_edit", "verify", "read_only"} or not prompt:
        return False
    try:
        root = selected_root.resolve(strict=True)
        if not root.is_dir():
            return False
    except OSError:
        return False
    exe = _trusted_pkcheck()
    subject = _subject_identity()
    if not exe or not subject:
        return False
    details = {
        "client": principal,
        "context": context_id,
        "project": str(root),
        "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
        "mode": mode,
        "guidance": (
            "step" if guidance_step else "session" if guidance_session else "none"
        ),
        "timeout": str(timeout_seconds),
        "retry": "true" if retry_transient else "false",
    }
    argv = [exe, "--action-id", ACTION, "--process", subject]
    for key, value in details.items():
        argv.extend(("--details", key, value))
    with _LOCK:
        # If already authorized without a new prompt, deny; this rejects
        # cached, global, or policy-wide implicit grants.
        if _check(argv) != 2:
            return False
        # Requires the owner to authenticate to the registered OS agent.
        # Policy must require auth_self, never an unconditional yes.
        return _check([*argv, "--allow-user-interaction"]) == 0
