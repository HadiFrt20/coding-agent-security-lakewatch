"""Generate the agentsec governance dashboard (Lakeview / AI-BI) JSON.

Usage:
  python3 -I src/dashboard/build_dashboard.py            # writes agentsec-governance.lvdash.json
  python3 -I src/dashboard/build_dashboard.py --tests DIR  # also writes one SQL file per query into DIR

Every dataset query uses bare table names (gold schema is set at deploy time with
--dataset-catalog agentsec --dataset-schema gold). The --tests output rewrites those names to
fully qualified names so the queries can be run through the CLI before deployment.
"""
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / "agentsec-governance.lvdash.json"
FQ_PREFIX = "agentsec.gold."
GOLD_TABLES = ["gateway_usage", "detection_signals", "alert_deliveries"]
WRITE_TOOLS = ["merge_pull_request", "push_files", "delete_branch"]
WRITE_TOOLS_SQL = ", ".join(f"'{t}'" for t in WRITE_TOOLS)

# Okabe-Ito based palette (colour-blind safe), semantic colours pinned as literal hex.
PALETTE = ["#0072B2", "#E69F00", "#009E73", "#CC79A7", "#56B4E9", "#F0E442", "#999999"]
SEVERITY_MAP = [
    {"value": "Critical", "color": "#FF7E5C"},
    {"value": "High", "color": "#E69F00"},
    {"value": "Medium", "color": "#56B4E9"},
    {"value": "Low", "color": "#999999"},
]
DECISION_MAP = [
    {"value": "DENY", "color": "#FF7E5C"},
    {"value": "ASK", "color": "#E69F00"},
    {"value": "MASK", "color": "#CC79A7"},
    {"value": "ALLOW", "color": "#009E73"},
]

# ---------------------------------------------------------------- datasets
# Each dataset: base SQL (bare names) + optional measures (name -> aggregate expression on base columns).
DATASETS = {
    "ds_usage": {
        "displayName": "Gateway usage (requests)",
        "sql": f"""
SELECT
  event_time,
  requester,
  CAST(COALESCE(session_metadata.client_session_id, 'unknown') AS STRING) AS session_id,
  COALESCE(session_metadata.coding_agent, 'unknown') AS coding_agent,
  COALESCE(destination_model, 'unknown') AS destination_model,
  COALESCE(session_metadata.smart_router_name, 'none') AS smart_router,
  CAST(status_code AS STRING) AS status_code,
  COALESCE(input_tokens, 0) AS input_tokens,
  COALESCE(output_tokens, 0) AS output_tokens,
  COALESCE(total_tokens, 0) AS total_tokens,
  CASE WHEN size(routing_information.attempts) > 1 THEN 1 ELSE 0 END AS is_fallback
FROM gateway_usage
WHERE service_type <> 'MCP_SERVICE' OR service_type IS NULL
""",
        "measures": {
            "Sessions": "COUNT(DISTINCT CASE WHEN `session_id` <> 'unknown' THEN `session_id` END)",
            "Users": "COUNT(DISTINCT `requester`)",
            "Requests": "COUNT(1)",
            "Total tokens": "SUM(`total_tokens`)",
            "Fallback requests": "SUM(`is_fallback`)",
            "Smart-routed requests": "SUM(CASE WHEN `smart_router` <> 'none' THEN 1 ELSE 0 END)",
            "Rate limited 429": "SUM(CASE WHEN `status_code` = '429' THEN 1 ELSE 0 END)",
            "Error responses": "SUM(CASE WHEN CAST(`status_code` AS INT) >= 400 THEN 1 ELSE 0 END)",
        },
    },
    "ds_mcp": {
        "displayName": "MCP tool calls",
        "sql": """
SELECT
  event_time,
  requester,
  mcp_metadata.tool_name AS mcp_tool,
  service_name,
  CAST(status_code AS STRING) AS status_code
FROM gateway_usage
WHERE mcp_metadata.tool_name IS NOT NULL
""",
        "measures": {
            "Tool calls": "COUNT(1)",
            "Write tool attempts": f"SUM(CASE WHEN `mcp_tool` IN ({WRITE_TOOLS_SQL}) THEN 1 ELSE 0 END)",
        },
    },
    "ds_writes": {
        "displayName": "MCP write-tool attempts",
        "sql": f"""
SELECT
  event_time,
  requester,
  mcp_metadata.tool_name AS mcp_tool,
  service_name,
  CAST(status_code AS STRING) AS status_code
FROM gateway_usage
WHERE mcp_metadata.tool_name IN ({WRITE_TOOLS_SQL})
ORDER BY event_time DESC
LIMIT 100
""",
        "measures": {},
    },
    "ds_guardrail": {
        "displayName": "Guardrail decisions",
        "sql": """
SELECT
  event_time,
  p.name AS policy_name,
  p.phase AS policy_phase,
  p.decision AS policy_decision
FROM gateway_usage
LATERAL VIEW explode(model_metadata.gateway_feature_results.service_policies) t AS p
WHERE p.decision IS NOT NULL
""",
        "measures": {"Policy decisions": "COUNT(1)"},
    },
    "ds_signals": {
        "displayName": "Detection signals",
        "sql": """
SELECT
  event_time,
  rule_name,
  severity,
  atlas_technique,
  user_name,
  session_id,
  summary
FROM detection_signals
""",
        "measures": {
            "Signals": "COUNT(1)",
            "Critical signals": "SUM(CASE WHEN `severity` = 'Critical' THEN 1 ELSE 0 END)",
            "Distinct sessions": "COUNT(DISTINCT `session_id`)",
        },
    },
    "ds_killchain": {
        "displayName": "Kill-chain correlations",
        "sql": """
SELECT
  event_time,
  severity,
  user_name,
  session_id,
  summary
FROM detection_signals
WHERE rule_name = 'agentsec_corr_killchain'
ORDER BY event_time DESC
LIMIT 50
""",
        "measures": {},
    },
    "ds_alerts": {
        "displayName": "Alert deliveries",
        "sql": """
SELECT
  received_at,
  severity,
  rule_name,
  atlas_technique,
  `user` AS user_name,
  session_id,
  summary
FROM alert_deliveries
""",
        "measures": {
            "Alerts delivered": "COUNT(1)",
            "Critical alerts": "SUM(CASE WHEN `severity` = 'Critical' THEN 1 ELSE 0 END)",
            "Users with alerts": "COUNT(DISTINCT `user_name`)",
        },
    },
    "ds_alert_feed": {
        "displayName": "Latest alerts",
        "sql": """
SELECT
  received_at,
  severity,
  rule_name,
  atlas_technique,
  `user` AS user_name,
  session_id,
  summary
FROM alert_deliveries
ORDER BY received_at DESC
LIMIT 50
""",
        "measures": {},
    },
}

# Field used by the global date-range filter, per dataset.
FILTER_FIELDS = {
    "ds_usage": "event_time",
    "ds_mcp": "event_time",
    "ds_writes": "event_time",
    "ds_guardrail": "event_time",
    "ds_signals": "event_time",
    "ds_killchain": "event_time",
    "ds_alerts": "received_at",
    "ds_alert_feed": "received_at",
}


# ---------------------------------------------------------------- field helpers
def M(name):
    return {"name": f"measure({name})", "expression": f"MEASURE(`{name}`)"}


def D(col):
    return {"name": col, "expression": f"`{col}`"}


def DAY(col):
    return {"name": f"daily({col})", "expression": f'DATE_TRUNC("DAY", `{col}`)'}


def query(ds, fields, disaggregated=False, name="main_query"):
    return {"name": name, "query": {"datasetName": ds, "fields": fields, "disaggregated": disaggregated}}


def frame(title):
    return {"showTitle": True, "title": title}


# ---------------------------------------------------------------- widgets
def text(name, md):
    return {"name": name, "multilineTextboxSpec": {"lines": [md]}}


def counter(name, ds, measure, title, period=None):
    fields = ([DAY(period)] if period else []) + [M(measure)]
    encodings = {"value": {"fieldName": f"measure({measure})", "displayName": measure}}
    if period:
        encodings["period"] = {"fieldName": f"daily({period})"}
    return {
        "name": name,
        "queries": [query(ds, fields)],
        "spec": {"version": 2, "widgetType": "counter", "encodings": encodings, "frame": frame(title)},
    }


def bar(name, ds, x, y_measure, title, color=None, color_map=None):
    fields = [D(x)] + ([D(color)] if color else []) + [M(y_measure)]
    x_enc = {"fieldName": x, "scale": {"type": "categorical"}, "displayName": x}
    color_enc = None
    if color:
        color_enc = {"fieldName": color, "scale": {"type": "categorical"}, "displayName": color}
        if color_map:
            color_enc["scale"]["mappings"] = color_map
    enc = {
        "x": x_enc,
        "y": {"fieldName": f"measure({y_measure})", "scale": {"type": "quantitative"}, "displayName": y_measure},
    }
    if color_enc:
        enc["color"] = color_enc
    return {
        "name": name,
        "queries": [query(ds, fields)],
        "spec": {"version": 3, "widgetType": "bar", "frame": frame(title), "encodings": enc},
    }


def line(name, ds, time_col, y_measure, title, color=None, color_map=None):
    fields = [DAY(time_col)] + ([D(color)] if color else []) + [M(y_measure)]
    enc = {
        "x": {"fieldName": f"daily({time_col})", "scale": {"type": "temporal"}, "displayName": "Day"},
        "y": {"fieldName": f"measure({y_measure})", "scale": {"type": "quantitative"}, "displayName": y_measure},
    }
    if color:
        color_enc = {"fieldName": color, "scale": {"type": "categorical"}, "displayName": color}
        if color_map:
            color_enc["scale"]["mappings"] = color_map
        enc["color"] = color_enc
    return {
        "name": name,
        "queries": [query(ds, fields)],
        "spec": {"version": 3, "widgetType": "line", "frame": frame(title), "encodings": enc},
    }


def table(name, ds, fields, columns, title, disaggregated):
    """columns: list of (fieldName, displayName)."""
    return {
        "name": name,
        "queries": [query(ds, fields, disaggregated=disaggregated)],
        "spec": {
            "version": 2,
            "widgetType": "table",
            "encodings": {"columns": [{"fieldName": f, "displayName": d} for f, d in columns]},
            "frame": frame(title),
        },
    }


def place(widget, x, y, w, h):
    return {"widget": widget, "position": {"x": x, "y": y, "width": w, "height": h}}


def build_pages():
    usage_ds = "ds_usage"
    pages = []

    # ---- (a) Agent usage
    p_a = [
        place(text("hdr-usage", "# a) Agent usage"), 0, 0, 12, 1),
        place(text("sub-usage", "Who runs which coding agent, on which models. Tokens are a cost proxy (not billed $). Source: system.ai_gateway.usage via gold.gateway_usage."), 0, 1, 12, 1),
        place(counter("kpi-sessions", usage_ds, "Sessions", "Sessions", period="event_time"), 0, 2, 3, 3),
        place(counter("kpi-users", usage_ds, "Users", "Users"), 3, 2, 3, 3),
        place(counter("kpi-requests", usage_ds, "Requests", "Requests", period="event_time"), 6, 2, 3, 3),
        place(counter("kpi-tokens", usage_ds, "Total tokens", "Tokens (cost proxy)", period="event_time"), 9, 2, 3, 3),
        place(line("chart-requests-daily", usage_ds, "event_time", "Requests", "Requests per day by coding agent", color="coding_agent"), 0, 5, 6, 6),
        place(bar("chart-tokens-model", usage_ds, "destination_model", "Total tokens", "Tokens by destination model (cost proxy)"), 6, 5, 6, 6),
        place(table("table-routing", usage_ds,
                    [D("destination_model"), D("smart_router"), M("Requests"), M("Fallback requests"), M("Total tokens")],
                    [("destination_model", "Destination model"), ("smart_router", "Smart router"),
                     ("measure(Requests)", "Requests"), ("measure(Fallback requests)", "Fallback requests"),
                     ("measure(Total tokens)", "Tokens (cost proxy)")],
                    "Routing and fallbacks by destination model", disaggregated=False), 0, 11, 12, 6),
        place(counter("kpi-fallbacks", usage_ds, "Fallback requests", "Requests with fallback"), 0, 17, 3, 3),
        place(counter("kpi-smart", usage_ds, "Smart-routed requests", "Smart-routed requests"), 3, 17, 3, 3),
        place(bar("chart-sessions-agent", usage_ds, "coding_agent", "Sessions", "Sessions by coding agent"), 6, 17, 6, 5),
    ]
    pages.append({"name": "agent_usage", "displayName": "a) Agent usage", "pageType": "PAGE_TYPE_CANVAS",
                  "layoutVersion": "GRID_V1", "layout": p_a})

    # ---- (b) Gateway controls
    p_b = [
        place(text("hdr-controls", "# b) Gateway controls"), 0, 0, 12, 1),
        place(text("sub-controls", "Status codes, rate limits, guardrail decisions, MCP tool calls and write-tool attempts. Guardrail decisions come from gateway_usage model_metadata (empty until guardrails are enabled on the model service). Blocks in traces need the unified trace table, which does not exist yet."), 0, 1, 12, 1),
        place(counter("kpi-429", usage_ds, "Rate limited 429", "Rate-limited (429)"), 0, 2, 3, 3),
        place(counter("kpi-errors", usage_ds, "Error responses", "Error responses (4xx/5xx)"), 3, 2, 3, 3),
        place(counter("kpi-tool-calls", "ds_mcp", "Tool calls", "MCP tool calls"), 6, 2, 3, 3),
        place(counter("kpi-write-attempts", "ds_mcp", "Write tool attempts", "Write-tool attempts"), 9, 2, 3, 3),
        place(bar("chart-status", usage_ds, "status_code", "Requests", "Requests by HTTP status code"), 0, 5, 6, 6),
        place(bar("chart-guardrail", "ds_guardrail", "policy_name", "Policy decisions", "Guardrail decisions by policy",
                  color="policy_decision", color_map=DECISION_MAP), 6, 5, 6, 6),
        place(bar("chart-mcp-tools", "ds_mcp", "mcp_tool", "Tool calls", "MCP tool calls by tool"), 0, 11, 6, 6),
        place(table("table-writes", "ds_writes",
                    [D("event_time"), D("requester"), D("mcp_tool"), D("service_name"), D("status_code")],
                    [("event_time", "Time"), ("requester", "Requester"), ("mcp_tool", "Write tool"),
                     ("service_name", "MCP service"), ("status_code", "HTTP status")],
                    "Write-tool attempts (latest 100)", disaggregated=True), 6, 11, 6, 6),
    ]
    pages.append({"name": "gateway_controls", "displayName": "b) Gateway controls", "pageType": "PAGE_TYPE_CANVAS",
                  "layoutVersion": "GRID_V1", "layout": p_b})

    # ---- (c) Detections
    sev_map = SEVERITY_MAP
    p_c = [
        place(text("hdr-detect", "# c) Detections"), 0, 0, 12, 1),
        place(text("sub-detect", "Lakewatch signals from agentsec rules. Stage rules S1-S4, correlation rule for kill chains. Source: gold.detection_signals (view over the Lakewatch signals table). Empty until stage rules fire."), 0, 1, 12, 1),
        place(counter("kpi-signals", "ds_signals", "Signals", "Signals"), 0, 2, 4, 3),
        place(counter("kpi-critical", "ds_signals", "Critical signals", "Critical signals"), 4, 2, 4, 3),
        place(counter("kpi-sessions-sig", "ds_signals", "Distinct sessions", "Sessions with signals"), 8, 2, 4, 3),
        place(line("chart-signals-daily", "ds_signals", "event_time", "Signals", "Signals over time by rule", color="rule_name"), 0, 5, 8, 6),
        place(bar("chart-severity", "ds_signals", "severity", "Signals", "Signals by severity", color="severity", color_map=sev_map), 8, 5, 4, 6),
        place(table("table-atlas", "ds_signals",
                    [D("atlas_technique"), D("rule_name"), M("Signals"), M("Critical signals")],
                    [("atlas_technique", "ATLAS technique"), ("rule_name", "Rule"),
                     ("measure(Signals)", "Signals"), ("measure(Critical signals)", "Critical")],
                    "ATLAS technique breakdown", disaggregated=False), 0, 11, 6, 6),
        place(bar("chart-atlas", "ds_signals", "atlas_technique", "Signals", "Signals by ATLAS technique",
                  color="severity", color_map=sev_map), 6, 11, 6, 6),
        place(table("table-killchain", "ds_killchain",
                    [D("event_time"), D("severity"), D("user_name"), D("session_id"), D("summary")],
                    [("event_time", "Time"), ("severity", "Severity"), ("user_name", "User"),
                     ("session_id", "Session"), ("summary", "Correlation summary")],
                    "Latest kill-chain correlations", disaggregated=True), 0, 17, 12, 6),
    ]
    pages.append({"name": "detections", "displayName": "c) Detections", "pageType": "PAGE_TYPE_CANVAS",
                  "layoutVersion": "GRID_V1", "layout": p_c})

    # ---- (d) Response
    p_d = [
        place(text("hdr-response", "# d) Response"), 0, 0, 12, 1),
        place(text("sub-response", "Alerts delivered by Lakewatch to the agentsec-soc App (alert_deliveries). Empty until the App writes deliveries."), 0, 1, 12, 1),
        place(counter("kpi-alerts", "ds_alerts", "Alerts delivered", "Alerts delivered"), 0, 2, 4, 3),
        place(counter("kpi-alerts-critical", "ds_alerts", "Critical alerts", "Critical alerts"), 4, 2, 4, 3),
        place(counter("kpi-alert-users", "ds_alerts", "Users with alerts", "Users with alerts"), 8, 2, 4, 3),
        place(line("chart-alerts-daily", "ds_alerts", "received_at", "Alerts delivered", "Alerts over time by severity",
                   color="severity", color_map=sev_map), 0, 5, 8, 6),
        place(bar("chart-alerts-atlas", "ds_alerts", "atlas_technique", "Alerts delivered", "Alerts by ATLAS technique",
                  color="severity", color_map=sev_map), 8, 5, 4, 6),
        place(table("table-alert-feed", "ds_alert_feed",
                    [D("received_at"), D("severity"), D("rule_name"), D("atlas_technique"), D("user_name"),
                     D("session_id"), D("summary")],
                    [("received_at", "Received"), ("severity", "Severity"), ("rule_name", "Rule"),
                     ("atlas_technique", "ATLAS"), ("user_name", "User"), ("session_id", "Session"),
                     ("summary", "Summary")],
                    "Latest alerts (50)", disaggregated=True), 0, 11, 12, 7),
    ]
    pages.append({"name": "response", "displayName": "d) Response", "pageType": "PAGE_TYPE_CANVAS",
                  "layoutVersion": "GRID_V1", "layout": p_d})

    # ---- Global filters
    filter_queries = []
    filter_fields = []
    for ds, col in FILTER_FIELDS.items():
        qname = f"f_{ds}"
        filter_queries.append({"name": qname, "query": {"datasetName": ds, "fields": [D(col)], "disaggregated": False}})
        filter_fields.append({"fieldName": col, "queryName": qname})
    p_f = [
        place({
            "name": "filter-date",
            "queries": filter_queries,
            "spec": {"version": 2, "widgetType": "filter-date-range-picker",
                     "encodings": {"fields": filter_fields}, "frame": frame("Date range (event time)")},
        }, 0, 0, 4, 2),
    ]
    pages.append({"name": "filters", "displayName": "Filters", "pageType": "PAGE_TYPE_GLOBAL_FILTERS",
                  "layoutVersion": "GRID_V1", "layout": p_f})
    return pages


def build():
    datasets = []
    for name, ds in DATASETS.items():
        lines = ds["sql"].strip("\n").splitlines()
        entry = {"name": name, "displayName": ds["displayName"],
                 "queryLines": [ln + "\n" for ln in lines]}
        if ds["measures"]:
            entry["columns"] = [{"displayName": k, "expression": v} for k, v in ds["measures"].items()]
        datasets.append(entry)
    theme = {
        "canvasBackgroundColor": {"light": "#FCFCFC", "dark": "#1F272D"},
        "widgetBackgroundColor": {"light": "#FFFFFF", "dark": "#11171C"},
        "widgetBorderColor": {"light": "#FFFFFF", "dark": "#11171C"},
        "fontColor": {"light": "#11171C", "dark": "#E8ECF0"},
        "selectionColor": {"light": "#0072B2", "dark": "#56B4E9"},
        "visualizationColors": PALETTE,
        "widgetHeaderAlignment": "LEFT",
    }
    return {"datasets": datasets, "pages": build_pages(), "uiSettings": {"theme": theme}}


# ---------------------------------------------------------------- test SQL
def fq(sql):
    for t in GOLD_TABLES:
        sql = re.sub(rf"(?<![\w.])FROM\s+{t}\b", f"FROM {FQ_PREFIX}{t}", sql)
    return sql


def base_sql(ds):
    return fq(DATASETS[ds]["sql"].strip())


def widget_test_sql(ds, fields, disaggregated):
    """Mimic what the dashboard runs for one widget query. Measures become their aggregate expression."""
    measures = DATASETS[ds]["measures"]
    selects, dims = [], []
    for i, f in enumerate(fields):
        expr = f["expression"]
        m = re.fullmatch(r"MEASURE\(`(.+)`\)", expr)
        if m:
            selects.append(f"{measures[m.group(1)]} AS `c{i}`")
        else:
            selects.append(f"{expr} AS `c{i}`")
            dims.append(str(i + 1))
    has_measure = len(dims) != len(fields)
    body = f"SELECT {', '.join(selects)} FROM ({base_sql(ds)}) t"
    if disaggregated:
        return body + " LIMIT 5"
    if has_measure and dims:
        return body + f" GROUP BY {', '.join(dims)} LIMIT 100"
    if has_measure:
        return body + " LIMIT 5"
    return body + " GROUP BY ALL LIMIT 100"


def test_cases():
    """Yield (label, sql) for every dataset and every widget query."""
    for name in DATASETS:
        yield f"ds-{name}", f"SELECT * FROM ({base_sql(name)}) t LIMIT 5"
    for page in build_pages():
        for item in page["layout"]:
            w = item["widget"]
            if "queries" not in w:
                continue
            for q in w["queries"]:
                qq = q["query"]
                if "spec" not in w:
                    continue
                if "fields" not in qq:
                    continue
                if w["spec"]["widgetType"].startswith("filter"):
                    yield f"{w['name']}-{q['name']}", f"SELECT {qq['fields'][0]['expression']} AS c0 FROM ({base_sql(qq['datasetName'])}) t LIMIT 5"
                    continue
                yield w["name"], widget_test_sql(qq["datasetName"], qq["fields"], qq.get("disaggregated", False))


def main(argv):
    dash = build()
    OUT.write_text(json.dumps(dash, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")
    if "--tests" in argv:
        tdir = pathlib.Path(argv[argv.index("--tests") + 1])
        tdir.mkdir(parents=True, exist_ok=True)
        for old in tdir.glob("*.sql"):
            old.unlink()
        n = 0
        for label, sql in test_cases():
            n += 1
            (tdir / f"{n:03d}_{label}.sql").write_text(sql + "\n", encoding="utf-8")
        print(f"wrote {n} test queries to {tdir}")


if __name__ == "__main__":
    main(sys.argv[1:])
