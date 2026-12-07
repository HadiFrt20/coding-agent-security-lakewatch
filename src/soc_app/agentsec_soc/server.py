"""agentsec-soc: signals poller (Lakewatch alerts), SOC alert inbox, a manual webhook route, and the two demo MCP servers."""

from __future__ import annotations

import json
import logging
import threading
from collections import deque
from contextlib import asynccontextmanager
from datetime import UTC, datetime

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, Response

from .alerts import normalize_alert
from .inbox import render_inbox
from .mcp import build_servers
from .poller import run_poller

log = logging.getLogger("agentsec_soc")


def create_app(store, workspace_host: str | None = None, poll=None, poll_interval_s: float = 30) -> FastAPI:
    """`poll`: optional zero-arg callable run in a background thread every `poll_interval_s`
    (the signals poller in production; None in tests that exercise the webhook only)."""

    @asynccontextmanager
    async def lifespan(_app):
        stop = threading.Event()
        t = None
        if poll is not None:
            t = threading.Thread(target=run_poller, args=(poll, poll_interval_s, stop),
                                 name="signals-poller", daemon=True)
            t.start()
        yield
        stop.set()
        if t is not None:
            t.join(timeout=5)

    app = FastAPI(title="agentsec-soc", lifespan=lifespan)

    @app.post("/webhook/lakewatch")
    async def lakewatch_webhook(request: Request):
        raw = await request.body()
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = {"unparsed_body": raw.decode("utf-8", "replace")}
        row = normalize_alert(payload)
        try:
            await run_in_threadpool(store.insert_alert, row)
        except Exception as exc:  # Lakewatch does not retry: keep the payload in the App log
            log.error("webhook_not_stored %s: %s", exc, row["raw_payload"])
            return JSONResponse({"status": "not_stored", "error": str(exc)[:300]}, status_code=503)
        log.info("webhook_stored rule=%s severity=%s alert_id=%s", row["rule_name"], row["severity"], row["alert_id"])
        return {"status": "stored", "rule_name": row["rule_name"], "severity": row["severity"]}

    calls: deque[dict] = deque(maxlen=500)
    calls_lock = threading.Lock()

    def log_call(server: str, tool: str, args: dict, result: dict) -> None:
        entry = {"at": datetime.now(UTC).isoformat(), "server": server, "tool": tool,
                 "arguments": args, "effect": "simulated" if server == "agentsec-repo-mcp" else "read",
                 "result": result["content"][0]["text"]}
        with calls_lock:
            calls.appendleft(entry)
        log.info("mcp_call %s", json.dumps(entry))

    servers = build_servers(log_call)

    @app.get("/mcp/{server}")
    def mcp_get(server: str):
        # Streamable HTTP: no server-initiated SSE stream offered.
        return Response(status_code=405, headers={"Allow": "POST"})

    @app.post("/mcp/{server}")
    async def mcp_endpoint(server: str, request: Request):
        srv = servers.get(server)
        if srv is None:
            return JSONResponse({"detail": "unknown MCP server"}, status_code=404)
        try:
            msg = await request.json()
        except ValueError:
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
        if isinstance(msg, list):
            if not msg:
                return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
            out = [r for r in (srv.handle(m) for m in msg) if r is not None]
            return JSONResponse(out) if out else Response(status_code=202)
        res = srv.handle(msg)
        return JSONResponse(res) if res is not None else Response(status_code=202)

    @app.get("/api/mcp-calls")
    def api_mcp_calls():
        with calls_lock:
            return {"calls": list(calls)}

    @app.get("/", response_class=HTMLResponse)
    def inbox():
        with calls_lock:
            snapshot = list(calls)
        return render_inbox(store.list_alerts(), snapshot, workspace_host)

    @app.get("/api/alerts")
    def api_alerts():
        return {"alerts": store.list_alerts()}

    return app
