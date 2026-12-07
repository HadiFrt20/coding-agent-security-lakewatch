"""Server-rendered SOC alert inbox (no JS framework; auto-refresh every 10 s).

Lakewatch keeps every alert. The inbox shows one row per (rule, user, session) for the rules in
COLLAPSE_RULES: the kill chain re-alerts when a new stage lands, and S2 raises one alert per
injection indicator and per guardrail DENY in the same session. The primary row is the highest
stage count (kill chain) or the latest alert (S2), and the earlier alerts sit under "History".
The JSON API (/api/alerts) is not collapsed.
"""

from __future__ import annotations

import json
import re
from html import escape

SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
SEV_COLOR = {"Critical": "#e5484d", "High": "#f76b15", "Medium": "#ffb224", "Low": "#3e9b4f", "Info": "#8b8d98"}

KILLCHAIN = "agentsec_corr_killchain"
S2 = "agentsec_s2_mcp_injection"
COLLAPSE_RULES = (KILLCHAIN, S2)
# S2 falls back to the gateway trace id as session when no coding-agent session is found (curl, non-agent
# traffic). Those rows stay in alert_deliveries and /api/alerts but are hidden from the inbox table.
TRACE_ID = re.compile(r"[0-9a-f]{32}")

CSS = """
*{box-sizing:border-box}body{margin:0;font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
background:#0f1115;color:#e6e7ea}header{padding:20px 28px;border-bottom:1px solid #23262d;display:flex;
align-items:baseline;gap:16px}h1{font-size:18px;margin:0;font-weight:600}.sub{color:#8b8d98}main{padding:20px 28px}
.kpis{display:flex;gap:12px;margin-bottom:20px}.kpi{background:#161920;border:1px solid #23262d;border-radius:8px;
padding:10px 16px;min-width:110px}.kpi b{display:block;font-size:22px}.kpi span{color:#8b8d98;font-size:12px}
table{width:100%;border-collapse:collapse;background:#161920;border:1px solid #23262d;border-radius:8px;overflow:hidden}
th,td{padding:9px 12px;text-align:left;border-bottom:1px solid #23262d;vertical-align:top}th{color:#8b8d98;
font-weight:500;font-size:12px;text-transform:uppercase;letter-spacing:.04em}tr:last-child td{border-bottom:0}
.sev{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;color:#0f1115}
code{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;color:#c1c4cc}a{color:#7cb7ff}h2{font-size:14px;
margin:28px 0 10px;color:#c1c4cc}.empty{padding:28px;text-align:center;color:#8b8d98}.muted{color:#5c5f68}
.note{color:#f0b35c;font-size:12px;margin-top:4px}details{margin-top:6px}summary{color:#8b8d98;cursor:pointer;font-size:12px}
.hist{font-size:12px;color:#8b8d98;margin:4px 0 0 12px}
"""


def _cell(v) -> str:
    return escape(str(v)) if v not in (None, "") else '<span class="muted">-</span>'


def _sev(sev) -> str:
    color = SEV_COLOR.get(sev or "", "#8b8d98")
    return f'<span class="sev" style="background:{color}">{escape(sev or "?")}</span>'


def alert_link(host: str | None, alert_id: str | None) -> str:
    if not host or not alert_id:
        return '<span class="muted">-</span>'
    url = f"{host.rstrip('/')}/lakewatch/alerts/{escape(alert_id, quote=True)}"
    return f'<a href="{url}" target="_blank" rel="noopener">Open in Lakewatch</a>'


def _payload_context(alert: dict) -> dict:
    """The Lakewatch signal context (JSON string in signals, kept in raw_payload by the poller)."""
    try:
        payload = json.loads(alert.get("raw_payload") or "{}")
    except (TypeError, ValueError):
        return {}
    ctx = payload.get("context") if isinstance(payload, dict) else None
    if isinstance(ctx, str):
        try:
            ctx = json.loads(ctx)
        except ValueError:
            ctx = None
    return ctx if isinstance(ctx, dict) else {}


def stage_count(alert: dict) -> int:
    try:
        return int(_payload_context(alert).get("stage_count"))
    except (TypeError, ValueError):
        pass
    m = re.search(r"(\d+) stages", alert.get("summary") or "")
    return int(m.group(1)) if m else 0


def is_trace_keyed(alert: dict) -> bool:
    return alert.get("rule_name") == S2 and bool(TRACE_ID.fullmatch(alert.get("session_id") or ""))


def collapse_alerts(alerts: list[dict]) -> list[dict]:
    """One row per (rule, user, session) for COLLAPSE_RULES; other alerts pass through unchanged.

    Each returned row is a copy of the primary alert with `history` (earlier alerts, newest first),
    `collapsed_count` and `note` (for the kill chain: "escalated 2 -> 3 stages"). Sorted newest first.
    """
    groups: dict[tuple, list[dict]] = {}
    rows: list[dict] = []
    for a in alerts:
        if a.get("rule_name") in COLLAPSE_RULES and a.get("session_id"):
            groups.setdefault((a["rule_name"], a.get("user"), a["session_id"]), []).append(a)
        else:
            rows.append({**a, "history": [], "collapsed_count": 1, "note": None})
    for (rule, _user, _session), members in groups.items():
        members = sorted(members, key=lambda a: str(a.get("received_at") or ""), reverse=True)
        if rule == KILLCHAIN:
            primary = max(members, key=lambda a: (stage_count(a), str(a.get("received_at") or "")))
            first = min(members, key=lambda a: str(a.get("received_at") or ""))
            top, start = stage_count(primary), stage_count(first)
            if top > start:
                note = f"escalated {start} → {top} stages ({len(members)} alerts)"
            else:
                note = f"{len(members)} alerts, {top} stages"
        else:
            primary = members[0]
            note = f"{len(members)} alerts for this session collapsed (latest shown)"
        history = [m for m in members if m is not primary]
        rows.append({**primary, "received_at": members[0].get("received_at"), "history": history,
                     "collapsed_count": len(members), "note": note if len(members) > 1 else None})
    return sorted(rows, key=lambda r: str(r.get("received_at") or ""), reverse=True)


def _history(row: dict, host: str | None) -> str:
    if not row.get("history"):
        return ""
    items = "".join(
        f"<div class='hist'>{_cell((h.get('received_at') or '')[:19].replace('T', ' '))} · "
        f"{_sev(h.get('severity'))} {_cell(h.get('summary'))} · {alert_link(host, h.get('alert_id'))}</div>"
        for h in row["history"])
    return f"<details><summary>History ({len(row['history'])} earlier)</summary>{items}</details>"


def render_inbox(alerts: list[dict], calls: list[dict], host: str | None) -> str:
    hidden = [a for a in alerts if is_trace_keyed(a)]
    visible = collapse_alerts([a for a in alerts if not is_trace_keyed(a)])
    counts = {s: sum(1 for a in visible if a.get("severity") == s) for s in SEV_ORDER[:4]}
    kpis = "".join(f'<div class="kpi"><b style="color:{SEV_COLOR[s]}">{n}</b><span>{s}</span></div>'
                   for s, n in counts.items())
    if visible:
        rows = "".join(
            "<tr>"
            f"<td><code>{_cell((a.get('received_at') or '')[:19].replace('T', ' '))}</code></td>"
            f"<td>{_sev(a.get('severity'))}</td>"
            f"<td><code>{_cell(a.get('rule_name'))}</code></td>"
            f"<td><code>{_cell(a.get('atlas_technique'))}</code></td>"
            f"<td>{_cell(a.get('user'))}</td>"
            f"<td><code>{_cell(a.get('session_id'))}</code></td>"
            f"<td>{_cell(a.get('summary'))}"
            + (f"<div class='note'>{escape(a['note'])}</div>" if a.get("note") else "")
            + _history(a, host) + "</td>"
            f"<td>{alert_link(host, a.get('alert_id'))}</td>"
            "</tr>" for a in visible)
        table = ("<table><thead><tr><th>Received (UTC)</th><th>Severity</th><th>Rule</th><th>ATLAS</th>"
                 "<th>User</th><th>Session</th><th>Summary</th><th>Lakewatch</th></tr></thead>"
                 f"<tbody>{rows}</tbody></table>")
    else:
        table = '<table><tr><td class="empty">No alerts yet. Polling Lakewatch signals every 30 s.</td></tr></table>'
    hidden_note = ""
    if hidden:
        hidden_note = (f"<p class='muted'>{len(hidden)} S2 alert(s) keyed to a trace id (no coding-agent session) "
                       "are hidden here; they stay in /api/alerts.</p>")
    if calls:
        crow = "".join(
            f"<tr><td><code>{_cell((c.get('at') or '')[:19].replace('T', ' '))}</code></td><td><code>{_cell(c['server'])}</code></td>"
            f"<td><code>{_cell(c['tool'])}</code></td><td>{_cell(c['effect'])}</td>"
            f"<td><code>{_cell(c['arguments'])}</code></td></tr>" for c in calls[:50])
        ctable = ("<table><thead><tr><th>At (UTC)</th><th>MCP server</th><th>Tool</th><th>Effect</th>"
                  f"<th>Arguments</th></tr></thead><tbody>{crow}</tbody></table>")
    else:
        ctable = '<table><tr><td class="empty">No MCP tool calls since the App started.</td></tr></table>'
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="10">'
        f"<title>agentsec SOC inbox</title><style>{CSS}</style></head><body>"
        '<header><h1>agentsec SOC · Alert inbox</h1><span class="sub">Lakewatch alerts (signals poll) · '
        "refreshes every 10 s</span></header><main>"
        f'<div class="kpis">{kpis}</div>{table}{hidden_note}'
        '<h2>Demo MCP servers · tool calls (agentsec-docs-mcp, agentsec-repo-mcp)</h2>'
        f"{ctable}</main></body></html>"
    )
