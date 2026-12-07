from agentsec_soc.alerts import normalize_alert
from agentsec_soc.store import SqlStore


class FakeSql:
    """Stands in for the Databricks SQL Statement API (the system boundary)."""

    def __init__(self, rows=None, fail_on=None):
        self.statements = []
        self.rows = rows or []
        self.fail_on = fail_on

    def __call__(self, sql, params=None):
        self.statements.append((sql, params or {}))
        if self.fail_on and self.fail_on in sql:
            raise RuntimeError("PERMISSION_DENIED")
        return self.rows


def test_insert_is_parameterized_into_the_contract_table():
    sql = FakeSql()
    row = normalize_alert({"rule_name": "agentsec_s1_secret_file_access", "title": "it's'; DROP TABLE x;--"})
    SqlStore(sql).insert_alert(row)
    stmt, params = sql.statements[-1]
    assert "INSERT INTO agentsec.gold.alert_deliveries" in stmt
    assert "DROP TABLE" not in stmt
    assert params["summary"] == "it's'; DROP TABLE x;--"
    assert set(params) == {"received_at", "rule_name", "severity", "atlas_technique", "user",
                           "session_id", "summary", "raw_payload"}


def test_list_enriches_user_and_session_from_signals():
    sql = FakeSql(rows=[{"received_at": "2026-12-05T10:00:00", "rule_name": "agentsec_s5_gateway_bypass",
                         "user": "u@example.com", "session_id": None, "alert_id": "a1"}])
    out = SqlStore(sql).list_alerts()
    assert out[0]["user"] == "u@example.com"
    stmt, _ = sql.statements[-1]
    assert "agentsec.__lakewatch.signals" in stmt


def test_list_falls_back_when_signals_view_is_not_readable():
    sql = FakeSql(rows=[{"received_at": "t", "rule_name": "r", "alert_id": None}], fail_on="__lakewatch")
    out = SqlStore(sql).list_alerts()
    assert out == [{"received_at": "t", "rule_name": "r", "alert_id": None}]
    assert "__lakewatch" not in sql.statements[-1][0]


def test_fallback_is_remembered_after_signals_failure():
    sql = FakeSql(rows=[], fail_on="__lakewatch")
    store = SqlStore(sql)
    store.list_alerts()
    n = len(sql.statements)
    store.list_alerts()
    assert len(sql.statements) == n + 1  # second refresh: plain query only
