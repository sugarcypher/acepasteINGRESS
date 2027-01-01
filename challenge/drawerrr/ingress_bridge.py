"""Keeps one local Node worker (worker.mjs, running @acepaste/ingress) alive and talks to it by JSON lines.

No network: the worker is started with DRAWERRR_NO_NETWORK=1 and makes no requests. If the worker fails or
answers badly, callers fail closed (block an action, flag a text).
"""

from __future__ import annotations

import atexit
import json
import os
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
_lock = threading.Lock()
_proc: subprocess.Popen[str] | None = None


def _start() -> subprocess.Popen[str]:
    env = dict(os.environ)
    env["DRAWERRR_NO_NETWORK"] = "1"
    # keep Ingress state (receipts, caches) out of the real home directory
    env["HOME"] = env.get("INGRESS_DRAWERRR_HOME") or tempfile.mkdtemp(prefix="ingress-drawerrr-")
    p = subprocess.Popen(
        [os.environ.get("NODE", "node"), str(HERE / "worker.mjs")],
        cwd=str(HERE), env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True, encoding="utf-8", bufsize=1,
    )
    atexit.register(p.kill)
    return p


def ask(request: dict[str, Any]) -> dict[str, Any]:
    global _proc
    with _lock:
        if _proc is None or _proc.poll() is not None:
            _proc = _start()
        assert _proc.stdin and _proc.stdout
        _proc.stdin.write(json.dumps(request, ensure_ascii=False) + "\n")
        _proc.stdin.flush()
        line = _proc.stdout.readline()
    if not line:
        raise RuntimeError("ingress worker exited")
    out = json.loads(line)
    if "error" in out:
        raise RuntimeError(out["error"])
    return out
