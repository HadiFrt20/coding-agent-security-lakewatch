"""Pull Lakewatch alerts into the inbox by polling agentsec.__lakewatch.signals.

Why not the webhook: Databricks Apps require Databricks OAuth on every request and Lakewatch's
webhook export sends no token, so a push to /webhook/lakewatch would be rejected with 401 before
it reached this code. The App's service principal already has SELECT on the signals view, so it
pulls instead. One delivery row per alert_id; alerts already in alert_deliveries are skipped.
"""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import Callable

from .alerts import normalize_alert
from .store import SIGNALS, TABLE

log = logging.getLogger("agentsec_soc")

LOOKBACK = "INTERVAL 24 HOURS"

NEW_ALERTS_SQL = f"""
WITH s AS (
  SELECT alert_id,
         max_by(rule_name, event_time) AS rule_name,
         max_by(severity, event_time)  AS severity,
         max_by(summary, event_time)   AS summary,
         max_by(context, event_time)   AS context,
         min(event_time)               AS first_seen,
         count(*)                      AS signal_count
  FROM {SIGNALS}
  WHERE alert_id IS NOT NULL AND created_at >= current_timestamp() - {LOOKBACK}
  GROUP BY alert_id
),
delivered AS (
  SELECT get_json_object(raw_payload, '$.alert_id') AS alert_id FROM {TABLE}
)
SELECT s.* FROM s LEFT ANTI JOIN delivered d ON s.alert_id = d.alert_id
ORDER BY s.first_seen"""


def poll_once(execute: Callable, store) -> int:
    """Insert one delivery row per new alert; return how many were inserted."""
    n = 0
    for sig in execute(NEW_ALERTS_SQL, {}):
        payload = {
            "source": "signals_poll",
            "alert_id": sig.get("alert_id"),
            "rule_name": sig.get("rule_name"),
            "severity": sig.get("severity"),
            "summary": sig.get("summary"),
            "context": sig.get("context"),
            "first_seen": sig.get("first_seen"),
            "signal_count": sig.get("signal_count"),
        }
        store.insert_alert(normalize_alert(payload))
        n += 1
    if n:
        log.info("signals_poll stored %d new alert(s)", n)
    return n


def run_poller(poll: Callable[[], object], interval_s: float, stop: threading.Event) -> None:
    """Call `poll` every `interval_s` until `stop` is set. Errors are logged, never raised."""
    while not stop.is_set():
        try:
            poll()
        except Exception as exc:
            log.warning("signals_poll failed: %s", json.dumps(str(exc))[:300])
        stop.wait(interval_s)
