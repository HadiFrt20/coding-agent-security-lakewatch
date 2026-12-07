"""Databricks App entrypoint for agentsec-soc."""

import logging
import os

from agentsec_soc.poller import poll_once
from agentsec_soc.server import create_app
from agentsec_soc.store import MemoryStore, SqlStore, statement_executor

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")


def _host() -> str | None:
    h = os.environ.get("DATABRICKS_HOST")
    if not h:
        return None
    return h if h.startswith("http") else f"https://{h}"


_wh = os.environ.get("DATABRICKS_WAREHOUSE_ID")
if _wh:
    _execute = statement_executor(_wh)
    store = SqlStore(_execute)
    _poll = lambda: poll_once(_execute, store)  # noqa: E731  Lakewatch alerts via signals (no webhook auth)
else:
    store, _poll = MemoryStore(), None
app = create_app(store, workspace_host=_host(), poll=_poll,
                 poll_interval_s=float(os.environ.get("AGENTSEC_POLL_INTERVAL_S", "30")))
