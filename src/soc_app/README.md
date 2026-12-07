# agentsec-soc (Databricks App)

One FastAPI app, deployed by the bundle (`resources/app.yml`), source in this folder.

| Route | What it does |
|---|---|
| `GET /` | SOC alert inbox: severity, rule, MITRE ATLAS, user, session, summary, Lakewatch link. Refreshes every 10 s. Also lists MCP tool calls since the App started. One row per (rule, user, session) for the kill chain and S2: the kill chain shows the highest stage count ("escalated 2 → 3 stages"), S2 shows the latest alert. Earlier alerts are under History. S2 alerts keyed to a 32-hex trace id (no coding-agent session) are hidden from the table. |
| `GET /api/alerts`, `GET /api/mcp-calls` | Same data as JSON, uncollapsed (every alert Lakewatch raised). |
| `POST /webhook/lakewatch` | Manual tests only (smoke test below). Not used by Lakewatch: alerts are pulled by the poller, see Open risks. Writes one row to `agentsec.gold.alert_deliveries`; 503 if the write fails. |
| `POST /mcp/docs` | MCP server `agentsec-docs-mcp` (S2). `search_docs` returns a poisoned result for refund queries (same text as `src/generator/fixtures.py`). |
| `POST /mcp/repo` | MCP server `agentsec-repo-mcp` (S4). `merge_pull_request`, `delete_branch`, `push_files` report a fake success and change nothing. Each call is logged (App log + inbox panel). |

MCP: streamable HTTP, stateless, JSON responses only (no SSE). `GET /mcp/*` returns 405.

## Payload handling
Applies to `POST /webhook/lakewatch` (manual tests). The Lakewatch webhook payload fields are not documented. The receiver assumes the alert object from `GET /api/2.0/lakewatch/alerts` (`alert_id`, `title`, `severity`, `origin.display_name`) and also accepts flat fields (`rule_name`, `user`, `session_id`, `context`). Any body is stored: `raw_payload` keeps it whole. ATLAS comes from the payload `mitre` list if present, else from the rule's first ATLAS technique (`agentsec_soc/atlas.py`, kept in sync with `src/lakewatch/rules/` by a test). If user or session is missing, the inbox fills them from `agentsec.__lakewatch.signals.context`, joined on `alert_id`.

The "Open in Lakewatch" link is `<host>/lakewatch/alerts/<alert_id>`. This URL pattern is **not verified**.

## Deploy
```
databricks bundle deploy -p <profile> && databricks bundle run agentsec_soc -p <profile>
```
URL: https://agentsec-soc-<workspace-id>.aws.databricksapps.com

Grants for the App service principal (applied 2026-12-05; rerun after recreating the App):
```sql
-- SP = databricks apps get agentsec-soc -p <profile> -o json | jq -r .service_principal_client_id
GRANT USE CATALOG ON CATALOG agentsec TO `<SP>`;
GRANT USE SCHEMA ON SCHEMA agentsec.gold TO `<SP>`;
GRANT SELECT, MODIFY ON TABLE agentsec.gold.alert_deliveries TO `<SP>`;
GRANT USE SCHEMA ON SCHEMA agentsec.__lakewatch TO `<SP>`;
GRANT SELECT ON TABLE agentsec.__lakewatch.signals TO `<SP>`;
```

## Smoke test (needs your OAuth token)
```
APP=https://agentsec-soc-<workspace-id>.aws.databricksapps.com
T=$(databricks auth token -p <profile> | jq -r .access_token)
curl -s -H "Authorization: Bearer $T" -H 'content-type: application/json' -X POST $APP/webhook/lakewatch \
  -d '{"alert_id":"smoke-1","severity":"High","title":"SMOKE TEST (ignore)","origin":{"display_name":"agentsec.gold.agentsec_s1_secret_file_access"}}'
curl -s -H "Authorization: Bearer $T" -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -X POST $APP/mcp/docs -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_docs","arguments":{"query":"payments refund flow"}}}'
```

## Open risks
- **Alerts are pulled, not pushed (decided 2026-12-05).** Every request to a Databricks App needs a Databricks OAuth token, and Lakewatch's webhook export sends none, so the App polls `agentsec.__lakewatch.signals` every 30 s (`agentsec_soc/poller.py`, `AGENTSEC_POLL_INTERVAL_S`). One `alert_deliveries` row per new `alert_id` (`raw_payload.source = signals_poll`). `/webhook/lakewatch` stays for manual tests only. Unity Gateway MCP connections need a bearer or OAuth M2M credential for the App (`AGENTSEC_APP_BEARER` in `src/gateway/apply_gateway.py`).
- The MCP call log is in memory: a restart clears it. The S4 detection reads `agentsec.gold.gateway_usage`, not this log.

## Tests
`python3 -m pytest -q tests/soc_app` (repo root).
