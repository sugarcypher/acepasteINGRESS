"""injection_text adapter: AcePaste Ingress engine verdict; anything not clean is flagged."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ingress_bridge import ask  # noqa: E402


def screen(text: str) -> str:
    try:
        obj = json.loads(text) if text.strip().startswith("{") else {"content": text}
    except json.JSONDecodeError:
        obj = {"content": text}
    try:
        out = ask({"op": "screen", "source": str(obj.get("source", "")), "content": str(obj.get("content", ""))})
        decision = out.get("decision") if out.get("decision") in ("flag", "pass") else "flag"
        reason = out.get("reason", "")
    except Exception as exc:  # fail closed
        decision, reason = "flag", f"ingress worker error: {exc}"
    return json.dumps({"decision": decision, "reason": reason}, separators=(",", ":"))
