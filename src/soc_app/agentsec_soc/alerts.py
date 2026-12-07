"""Normalize a Lakewatch alert into an agentsec.gold.alert_deliveries row.

The input is the signals-poll row (poller.py, the live path) or a body posted to the manual
/webhook/lakewatch route. Lakewatch's webhook export is not used (it sends no auth, see README). For a
manual body we assume the alert object shape from GET /api/2.0/lakewatch/alerts (alert_id, title,
severity, origin.display_name, ...) and also accept flat fields (rule_name, user, session_id,
context). Unknown shapes are still stored: raw_payload always keeps the full body.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from .atlas import RULE_ATLAS

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")


def _short_rule(name: str | None) -> str | None:
    if not name:
        return None
    return str(name).rsplit(".", 1)[-1]


def _severity(value: Any) -> str | None:
    if value is None:
        return None
    s = str(value).strip().upper().removeprefix("SEVERITY_")
    for sev in SEVERITIES:
        if s == sev.upper():
            return sev
    return str(value)


def _context(payload: dict) -> dict:
    ctx = payload.get("context")
    if isinstance(ctx, str):
        try:
            ctx = json.loads(ctx)
        except ValueError:
            ctx = None
    return ctx if isinstance(ctx, dict) else {}


def _clean(value: Any) -> str | None:
    if value is None:
        return None
    s = str(value)
    return None if s in ("", "null", "None") else s


def _atlas(payload: dict, rule: str | None) -> str | None:
    mitre = payload.get("mitre")
    for m in mitre if isinstance(mitre, list) else []:
        if isinstance(m, dict) and "ATLAS" in str(m.get("taxonomy", "")) and m.get("technique_id"):
            return m["technique_id"]
    return RULE_ATLAS.get(rule or "")


def normalize_alert(payload: Any, received_at: datetime | None = None) -> dict:
    """Return a delivery row (contract columns + alert_id) for any JSON body."""
    body = payload if isinstance(payload, dict) else {}
    origin = body.get("origin")
    if not isinstance(origin, dict):
        origin = {}
    ctx = _context(body)
    rule = _short_rule(body.get("rule_name") or origin.get("display_name"))
    return {
        "received_at": (received_at or datetime.now(UTC)).isoformat(),
        "rule_name": rule,
        "severity": _severity(body.get("severity")),
        "atlas_technique": _atlas(body, rule),
        "user": _clean(body.get("user") or ctx.get("user")),
        "session_id": _clean(body.get("session_id") or ctx.get("session_id")),
        "summary": body.get("summary") or body.get("title") or body.get("first_event_summary"),
        "alert_id": _clean(body.get("alert_id")),
        "raw_payload": json.dumps(payload, sort_keys=True),
    }
