"""Alert delivery storage. MemoryStore for tests/local dev, SqlStore for the deployed App."""

from __future__ import annotations

import logging
import threading
import time

log = logging.getLogger("agentsec_soc")


class MemoryStore:
    def __init__(self) -> None:
        self._rows: list[dict] = []
        self._lock = threading.Lock()

    def insert_alert(self, row: dict) -> None:
        with self._lock:
            self._rows.append(dict(row))

    def list_alerts(self, limit: int = 200) -> list[dict]:
        with self._lock:
            return sorted(self._rows, key=lambda r: r["received_at"], reverse=True)[:limit]


TABLE = "agentsec.gold.alert_deliveries"
SIGNALS = "agentsec.__lakewatch.signals"
COLUMNS = ("received_at", "rule_name", "severity", "atlas_technique", "user", "session_id", "summary", "raw_payload")

_BASE = f"""
SELECT received_at, rule_name, severity, atlas_technique, `user`, session_id, summary, raw_payload,
       get_json_object(raw_payload, '$.alert_id') AS alert_id
FROM {TABLE}"""

_PLAIN = f"""{_BASE}
ORDER BY received_at DESC LIMIT :lim"""

# The webhook payload may lack user/session; Lakewatch signals carry them in `context`, keyed by alert_id.
_ENRICHED = f"""
WITH d AS ({_BASE}),
s AS (
  SELECT alert_id,
         max(nullif(get_json_object(context, '$.user'), 'null'))       AS s_user,
         max(nullif(get_json_object(context, '$.session_id'), 'null')) AS s_session
  FROM {SIGNALS}
  WHERE alert_id IN (SELECT alert_id FROM d WHERE alert_id IS NOT NULL)
  GROUP BY alert_id
)
SELECT d.received_at, d.rule_name, d.severity, d.atlas_technique,
       coalesce(d.`user`, s.s_user) AS `user`, coalesce(d.session_id, s.s_session) AS session_id,
       d.summary, d.raw_payload, d.alert_id
FROM d LEFT JOIN s ON d.alert_id = s.alert_id
ORDER BY d.received_at DESC LIMIT :lim"""


class SqlStore:
    """Reads/writes agentsec.gold.alert_deliveries. `execute(sql, params) -> list[dict]`."""

    RETRY_ENRICHED_AFTER_S = 300

    def __init__(self, execute, clock=time.monotonic) -> None:
        self._execute = execute
        self._clock = clock
        self._enriched_failed_at: float | None = None

    def insert_alert(self, row: dict) -> None:
        cols = ", ".join(f"`{c}`" for c in COLUMNS)
        vals = ", ".join(f"CAST(:{c} AS TIMESTAMP)" if c == "received_at" else f":{c}" for c in COLUMNS)
        self._execute(f"INSERT INTO {TABLE} ({cols}) VALUES ({vals})", {c: row.get(c) for c in COLUMNS})

    def list_alerts(self, limit: int = 200) -> list[dict]:
        failed = self._enriched_failed_at
        if failed is None or self._clock() - failed > self.RETRY_ENRICHED_AFTER_S:
            try:
                rows = self._execute(_ENRICHED, {"lim": limit})
                self._enriched_failed_at = None
                return rows
            except Exception as exc:  # signals view not readable: plain inbox, retry enrichment in 5 min
                log.warning("inbox enrichment from signals failed, using plain query: %s", exc)
                self._enriched_failed_at = self._clock()
        return self._execute(_PLAIN, {"lim": limit})


def statement_executor(warehouse_id: str, client=None):
    """Build `execute(sql, params)` on the Databricks SQL Statement API (App service principal auth)."""
    from databricks.sdk import WorkspaceClient
    from databricks.sdk.service.sql import StatementParameterListItem, StatementState

    w = client or WorkspaceClient()

    def execute(sql: str, params: dict | None = None) -> list[dict]:
        items = [StatementParameterListItem(name=k, value=None if v is None else str(v),
                                            type="INT" if isinstance(v, int) else "STRING")
                 for k, v in (params or {}).items()]
        r = w.statement_execution.execute_statement(statement=sql, warehouse_id=warehouse_id,
                                                    parameters=items, wait_timeout="30s")
        deadline = time.monotonic() + 120
        while r.status.state in (StatementState.PENDING, StatementState.RUNNING) and time.monotonic() < deadline:
            time.sleep(2)
            r = w.statement_execution.get_statement(r.statement_id)
        if r.status.state != StatementState.SUCCEEDED:
            err = r.status.error.message if r.status.error else r.status.state
            raise RuntimeError(f"SQL failed: {err}")
        if not r.result or not r.result.data_array:
            return []
        cols = [c.name for c in r.manifest.schema.columns]
        return [dict(zip(cols, rec)) for rec in r.result.data_array]

    return execute
