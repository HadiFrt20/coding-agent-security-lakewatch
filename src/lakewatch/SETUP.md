# Lakewatch setup: agentsec (workstream 04)

Workspace: `<profile>`. Only `agentsec` was created or changed. No other catalog was touched.

## Created via the REST API and SQL (done)

| Object | Name | How |
|---|---|---|
| Catalog | `agentsec` | `CREATE CATALOG IF NOT EXISTS` |
| Schemas | `agentsec.raw`, `agentsec.bronze`, `agentsec.gold` | `CREATE SCHEMA IF NOT EXISTS` |
| Volume | `agentsec.raw.openshell_logs` (`ocsf/`, `ocsf/_samples/`) | `CREATE VOLUME IF NOT EXISTS` |
| Lakewatch environment | `agentsec` | `POST /api/2.0/lakewatch/environments` with `{"catalog_name":"agentsec"}` |
| Lakewatch folders | `bronze`, `raw`, `gold` | `POST /api/2.0/lakewatch/folders` with `{"catalog_name","schema_name"}` |
| Parser | `agentsec_openshell_ocsf` (bronze, v1) | `POST /api/2.0/lakewatch/parsers`, body `{catalog_name, schema_name, parser_name, spec: <YAML string>}` |
| Parser | `agentsec_gateway_usage` (gold, v1) | same |
| Datasource | `agentsec_openshell` (ID `f5c571b0-40ca-4865-8f70-baf4dbbeab34`; autoloader **JSONL**, `include_existing_files: true`, `/Volumes/agentsec/raw/openshell_logs/ocsf/`, raw `raw.openshell_raw`, parser `agentsec_openshell_ocsf` v1 -> `raw.openshell_events`, every 15m) | `POST /api/2.0/lakewatch/datasources` (recreated 2026-12-05) |
| Datasource | `agentsec_gateway_usage` (ID `00c52b86-81cf-4461-a688-5984199bdfa3`; existing table `gold.gateway_usage_feed`, `include_existing_rows: true`, parser `agentsec_gateway_usage` v1 -> `gold.gateway_usage_parsed`, every 15m) | same (2026-12-05) |
| Streaming table | `agentsec.gold.gateway_usage_feed` (cron every 15 min) | `sql/gold_gateway_usage_feed.sql` |
| View | `agentsec.gold.gateway_traces` (agentsec-* spans of the shared trace table) | `sql/gold_gateway_traces.sql` |
| View | `agentsec.bronze.openshell_events` (over `raw.openshell_events`, `sample_label IS NULL`; rules read this) and `agentsec.bronze.openshell_events_all` (no filter; backtest reads this) | `sql/bronze_openshell_events.sql` (applied 2026-12-05) |
| Rules (6) | `agentsec_s1_secret_file_access`, `agentsec_s2_mcp_injection`, `agentsec_s3_egress_denied`, `agentsec_s4_destructive_write`, `agentsec_s5_gateway_bypass`, `agentsec_corr_killchain` | `POST /api/2.0/lakewatch/rules` with the rule YAML converted to JSON (`yq -o=json`), flat body |
| Grants | `USE SCHEMA` on `agentsec.__lakewatch`, `SELECT` on `agentsec.__lakewatch.signals` for the demo owner | `GRANT` SQL, needed so the backtest could read the signals view |
| View | `agentsec.gold.gateway_usage` | `CREATE OR REPLACE VIEW` over `system.ai_gateway.usage` (created here because workstream 02 had not created it) |

Rule IDs are in `BACKTEST.md`.

## Lakewatch API gotchas (learned 2026-12-05)

- Every datasource create/PATCH needs `warehouse_id` in the **body** (not the query string).
- Attach parsers with `PATCH .../datasources/{id}?update_mask=parsers`, body `{"warehouse_id", "parsers":[{"id":<parser_id>,"version":1,"target_table":{"table_name":...}}]}`. Updating `autoloader` needs the whole block (format, location, raw_table).
- Parsed tables must live in the datasource's own catalog.schema (`target_table.schema_name` must be empty or equal). Hence `raw.openshell_events` plus the bronze pass-through view.
- Immutable after create: `autoloader.format`, `autoloader.include_existing_files`, `existing_table.include_existing_rows`. Get them right or delete and recreate.
- `AUTOLOADER_FORMAT_JSON` reads each file as one multi-line document (a .jsonl gave 1 row of 9). OpenShell ships JSONL, so use `AUTOLOADER_FORMAT_JSONL`. Pretty-printed `.json` captures must be compacted to one line each.
- Auto Loader skips paths starting with `_` or `.`: `ocsf/_samples/` is never ingested. Live sample copies are in `ocsf/samples/` (9 SAMPLE + 5 ws01 captures = 14 events).
- An existing-table datasource over a VIEW on `system.ai_gateway.usage` fails at create with an opaque server error; over a Delta/streaming table it works. Hence `gateway_usage_feed`. Streaming tables reject `SCHEDULE EVERY n MINUTES`; use `SCHEDULE CRON`.
- The parser emits OCSF objects as VARIANT with the timestamp in `time`; the rules expect flattened columns (`event_time`, `user_name`, `session_id`, `file_path`, `dst_host`, ...). `bronze.openshell_events` does that projection; keep it in sync with the rules.
- `agentsec.__lakewatch.system_events` needs an explicit `GRANT SELECT` even for the catalog owner.

## Still open

### 1. Parser attach: DONE 2026-12-05 (API, see gotchas). 14/14 events parsed.

### 2. Gateway usage datasource: DONE 2026-12-05 via `gateway_usage_feed`.

### 3. Traces datasource `agentsec_gateway_traces` (not created)

Tracing is configured per metastore, not per workspace: every workspace on the shared metastore writes to one table, `AGENTSEC_TRACE_TABLE` in local/agentsec.env (another user's catalog). Do not repoint tracing to `agentsec.gold`; that would move everyone's traces and break the other user's setup. On 2026-12-05 this workspace (`<workspace-id>`) was added to the workspace bindings of the trace catalog (read-write); read access comes from `account users` (USE CATALOG, USE SCHEMA, SELECT). Rollback: `databricks workspace-bindings update-bindings catalog <trace catalog>` with `remove`.

View `agentsec.gold.gateway_traces` **created 2026-12-05** (`sql/gold_gateway_traces.sql`, filter `service_name LIKE '%agentsec-%'`; 0 rows until the first agentsec span lands) over `AGENTSEC_TRACE_TABLE`, filtered by `service_name` to the agentsec services (`agentsec-coding-agent`, `agentsec-docs-mcp`, `agentsec-repo-mcp`), so Lakewatch and the dashboards only ever see agentsec traffic, never other users' prompts. Build it after the first agentsec span lands (none yet as of 2026-12-05).

Then add an existing-table datasource over `agentsec.gold.gateway_traces` (not the raw shared table), with the trace parser (not yet written). Until then S2 cannot run. Fallback if tracing is changed before the demo: the inference table `agentsec.raw.agentsec_coding_agent_payload`.

### 4. Alerts to the SOC App: DONE 2026-12-05 by polling (no webhook)

Apps reject unauthenticated requests, and the Lakewatch webhook sends no token. So the `agentsec-soc` App polls `agentsec.__lakewatch.signals` every 30 s and writes one `agentsec.gold.alert_deliveries` row per new `alert_id` (see `src/soc_app/agentsec_soc/poller.py`). No Lakewatch alert destination is configured. Verified: the live S2 alert `8fd2176f…` was delivered within one poll.

### 5. Alerts table name

Not known yet. `agentsec.__lakewatch` currently has only `signals` and `system_events`. The alerts table appears once the first alert opens. Find it with:

`SELECT table_schema, table_name FROM agentsec.information_schema.tables WHERE table_name ILIKE '%alert%'`

### 6. Sample data: resolved 2026-12-05

The rules read `agentsec.bronze.openshell_events`, which excludes the 9 SAMPLE events (`sample_label IS NULL`). The samples stay in `agentsec.bronze.openshell_events_all`, which `backtest.py` reads by default. No new sample signals are produced.

## Remaining

- Traces datasource over `gold.gateway_traces` (§3): needs the trace parser and a first agentsec span (from workstream 01 runs).
