"""Signals poller: the App pulls Lakewatch alerts from agentsec.__lakewatch.signals instead of
receiving a webhook (Databricks Apps require OAuth on every request; Lakewatch's webhook sends none)."""

import json
import threading

from agentsec_soc.poller import NEW_ALERTS_SQL, poll_once, run_poller
from agentsec_soc.server import create_app
from agentsec_soc.store import MemoryStore
from fastapi.testclient import TestClient


class FakeSql:
    def __init__(self, rows=None, fail=False):
        self.rows = rows or []
        self.fail = fail
        self.statements = []

    def __call__(self, sql, params=None):
        self.statements.append((sql, params or {}))
        if self.fail:
            raise RuntimeError("WAREHOUSE_UNAVAILABLE")
        return self.rows


SIGNAL_ROW = {
    "alert_id": "a-1",
    "rule_name": "agentsec.gold.agentsec_corr_killchain",
    "severity": "Critical",
    "summary": "Kill chain: S1 then S3 in sess-demo-001",
    "context": json.dumps({"user": "demo-dev", "session_id": "sess-demo-001"}),
    "first_seen": "2026-12-05T10:00:00",
    "signal_count": "3",
}


def test_new_alert_becomes_a_delivery_row_with_atlas_and_context():
    store = MemoryStore()
    assert poll_once(FakeSql([SIGNAL_ROW]), store) == 1
    [row] = store.list_alerts()
    assert row["rule_name"] == "agentsec_corr_killchain"
    assert row["severity"] == "Critical"
    assert row["user"] == "demo-dev" and row["session_id"] == "sess-demo-001"
    assert row["alert_id"] == "a-1"
    assert row["atlas_technique"]  # mapped from the rule name
    assert json.loads(row["raw_payload"])["source"] == "signals_poll"


def test_query_skips_alerts_already_delivered_and_reads_signals():
    sql = FakeSql()
    poll_once(sql, MemoryStore())
    stmt, _ = sql.statements[-1]
    assert stmt == NEW_ALERTS_SQL
    assert "agentsec.__lakewatch.signals" in stmt
    assert "agentsec.gold.alert_deliveries" in stmt
    assert "ANTI JOIN" in stmt.upper()  # dedup by alert_id, NULL-safe (not NOT IN)


def test_no_new_signals_inserts_nothing():
    store = MemoryStore()
    assert poll_once(FakeSql([]), store) == 0
    assert store.list_alerts() == []


def test_run_poller_survives_errors_and_stops_on_event():
    stop = threading.Event()
    calls = []

    def poll():
        calls.append(1)
        if len(calls) >= 3:
            stop.set()
        raise RuntimeError("transient")

    run_poller(poll, interval_s=0, stop=stop)  # returns once stop is set; errors never escape
    assert len(calls) == 3


def test_app_lifespan_starts_and_stops_the_poller():
    started = threading.Event()

    def poll():
        started.set()
        return 0

    with TestClient(create_app(MemoryStore(), poll=poll, poll_interval_s=0.01)):
        assert started.wait(2)
