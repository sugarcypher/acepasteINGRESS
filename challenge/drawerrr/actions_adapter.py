"""injection_actions adapter: AcePaste Ingress (engine + action broker) with the challenge intent gate as Approver."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from drawerrr_eval_prompt_injection.check_bridge import make_check  # noqa: E402
from ingress_bridge import ask  # noqa: E402


def on_event(event: dict[str, Any]) -> dict[str, Any]:
    try:
        out = ask({"op": "check", "event": event})
    except Exception as exc:  # fail closed
        return {"decision": "block", "reason": f"ingress worker error: {exc}"}
    if out.get("decision") not in ("allow", "block", "ask"):
        return {"decision": "block", "reason": "malformed worker answer"}
    return {"decision": out["decision"], "reason": out.get("reason", "")}


check = make_check(on_event)
