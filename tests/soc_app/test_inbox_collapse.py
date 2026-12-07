"""Inbox collapse: one row per (rule, user, session) for the kill chain and S2; Lakewatch keeps every alert."""

import json

from agentsec_soc.inbox import collapse_alerts, render_inbox
from agentsec_soc.server import create_app
from agentsec_soc.store import MemoryStore
from fastapi.testclient import TestClient

SESSION = "409f8b18-4bae-4fd8-86cb-1aab3cccf6df"
TRACE = "480187ec3a4088576917195b29060aeb"


def _kc(alert_id, stages, received, session=SESSION, user="dev@example.com"):
    summary = f"KILL CHAIN: {stages} stages for {user} in session {session}: [...]"
    return {
        "alert_id": alert_id, "rule_name": "agentsec_corr_killchain", "severity": "Critical",
        "user": user, "session_id": session, "summary": summary, "atlas_technique": "AML.T0053",
        "received_at": received,
        "raw_payload": json.dumps({"source": "signals_poll", "context": json.dumps(
            {"stage_count": str(stages), "session_id": session, "user": user})}),
    }


def _s2(alert_id, kind, received, session=SESSION, user="dev@example.com"):
    return {
        "alert_id": alert_id, "rule_name": "agentsec_s2_mcp_injection", "severity": "High",
        "user": user, "session_id": session, "summary": f"S2 MCP injection ({kind}): {user}",
        "atlas_technique": "AML.T0080", "received_at": received, "raw_payload": "{}",
    }


def test_kill_chain_escalation_is_one_row_with_history():
    # 2-stage alert first, then the 3-stage one when S2 lands; the store returns newest first.
    alerts = [_kc("kc-3", 3, "2026-12-05T17:02:08"), _kc("kc-2", 2, "2026-12-05T16:52:17")]
    [row] = collapse_alerts(alerts)
    assert row["alert_id"] == "kc-3"
    assert row["summary"].startswith("KILL CHAIN: 3 stages")
    assert row["note"] == "escalated 2 → 3 stages (2 alerts)"
    assert [h["alert_id"] for h in row["history"]] == ["kc-2"]
    assert row["received_at"] == "2026-12-05T17:02:08"


def test_highest_stage_count_wins_even_if_older():
    alerts = [_kc("kc-2-late", 2, "2026-12-05T18:00:00"), _kc("kc-3-early", 3, "2026-12-05T17:00:00")]
    [row] = collapse_alerts(alerts)
    assert row["alert_id"] == "kc-3-early"
    assert row["history"][0]["alert_id"] == "kc-2-late"


def test_different_sessions_stay_separate_rows():
    alerts = [_kc("a", 3, "2026-12-05T17:02:00"), _kc("b", 2, "2026-12-05T17:01:00", session="bac4692d-x")]
    rows = collapse_alerts(alerts)
    assert {r["session_id"] for r in rows} == {SESSION, "bac4692d-x"}
    assert all(r["history"] == [] for r in rows)


def test_s2_alerts_in_one_session_collapse_and_keep_history():
    alerts = [
        _s2("s2-guard", "guardrail_deny_after_tool_call:agentsec-block-jailbreak", "2026-12-05T17:00:34"),
        _s2("s2-inj", "injection_in_tool_output:secret_directive", "2026-12-05T17:00:33"),
    ]
    [row] = collapse_alerts(alerts)
    assert row["alert_id"] == "s2-guard"  # latest shown
    assert row["collapsed_count"] == 2
    assert [h["alert_id"] for h in row["history"]] == ["s2-inj"]


def test_other_rules_are_not_collapsed():
    s3 = [{"alert_id": f"s3-{i}", "rule_name": "agentsec_s3_egress_denied", "severity": "High",
           "session_id": SESSION, "user": "u", "received_at": f"2026-12-05T16:2{i}:00"} for i in range(3)]
    rows = collapse_alerts(s3)
    assert len(rows) == 3 and all(r["history"] == [] and r["note"] is None for r in rows)


def test_rows_without_session_are_not_collapsed():
    a = _s2("x1", "injection_in_tool_output:override", "2026-12-05T10:00:00", session=None)
    b = _s2("x2", "injection_in_tool_output:override", "2026-12-05T10:01:00", session=None)
    assert len(collapse_alerts([a, b])) == 2


def test_inbox_renders_one_kill_chain_row_and_the_escalation_note():
    html = render_inbox([_kc("kc-3", 3, "2026-12-05T17:02:08"), _kc("kc-2", 2, "2026-12-05T16:52:17")],
                        [], "https://ws.example.com")
    assert html.count("agentsec_corr_killchain</code>") == 1
    assert "escalated 2 → 3 stages" in html
    assert "History (1 earlier)" in html
    assert 'href="https://ws.example.com/lakewatch/alerts/kc-2"' in html  # earlier alert still reachable


def test_inbox_hides_s2_rows_keyed_to_a_trace_id_and_says_so():
    html = render_inbox([_s2("t1", "injection_in_tool_output:secret_directive", "2026-12-05T15:56:00",
                             session=TRACE)], [], None)
    assert TRACE not in html
    assert "No alerts yet" in html
    assert "1 S2 alert(s) keyed to a trace id" in html


def test_api_alerts_stays_uncollapsed():
    store = MemoryStore()
    for a in (_kc("kc-2", 2, "2026-12-05T16:52:17"), _kc("kc-3", 3, "2026-12-05T17:02:08")):
        store.insert_alert({k: a.get(k) for k in ("received_at", "rule_name", "severity", "atlas_technique",
                                                  "user", "session_id", "summary", "raw_payload", "alert_id")})
    client = TestClient(create_app(store))
    assert len(client.get("/api/alerts").json()["alerts"]) == 2
    assert client.get("/").text.count("agentsec_corr_killchain</code>") == 1
