"""Idempotent setup of the AgentSec Unity Gateway configuration (workstream 02).

Creates or updates, in order:
  1. Model service agentsec.gold.agentsec-coding-agent (routing, fallbacks, rate limits,
     inference table, service policies). Create if missing, otherwise full config PATCH.
  2. Custom guardrail SQL function agentsec.gold.policy_pii_guard (src/gateway/policy_pii_guard.sql).
  3. EXECUTE grant on the model service for OPERATOR.
  4. Managed coding-agent config (`ug` picks this up) if none exists yet.
  5. Gold view agentsec.gold.gateway_usage (IF NOT EXISTS; existing definition is kept).
  6. MCP services agentsec-docs-mcp / agentsec-repo-mcp, only when AGENTSEC_APP_URL is set
     (the agentsec-soc App URL from workstream 03). Skipped otherwise and reported as pending.

Run from the repo root:
    python3 src/gateway/apply_gateway.py            # apply everything possible
    python3 src/gateway/apply_gateway.py --dry-run  # print the desired model-service config only
    AGENTSEC_APP_URL=https://<app>.databricksapps.com python3 src/gateway/apply_gateway.py

Nothing here runs `databricks bundle deploy`. Auth comes from the CLI profile in common.py.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from common import (  # noqa: E402
    CATALOG,
    HOST,
    EVALUATOR_MODEL_SERVICE,
    MCP_SERVICES,
    MODEL_SERVICE_FQN,
    MODEL_SERVICE_ID,
    MODEL_SERVICE_PARENT,
    OPERATOR,
    cli_api,
    run_sql,
)

HERE = pathlib.Path(__file__).resolve().parent
MS_PATH = "/api/2.1/unity-catalog/model-services/" + MODEL_SERVICE_FQN
PII_FUNCTION = f"{CATALOG}.gold.policy_pii_guard"
MCP_WRITE_ASK_FUNCTION = f"{CATALOG}.gold.policy_mcp_write_ask"
JAILBREAK_RANK, PII_RANK, UNSAFE_RANK = 1, 2, 3


TIER_SERVICES = {
    # service id: (primary model, fallback chain, inference table prefix)
    "agentsec-sonnet": ("databricks-claude-sonnet-5-5", ["databricks-claude-sonnet-5-5", "databricks-glm-5-3"], "agentsec_sonnet"),
    "agentsec-haiku": ("databricks-claude-haiku-5-5", ["databricks-claude-haiku-5-5", "databricks-glm-5-3-flash"], "agentsec_haiku"),
}
PROJECT_TAG = ("project", "agentsec")
BUDGET_ID = "493bd994-316d-404b-96de-500d622e2075"


def _dest(name: str, model: str, primary: bool) -> dict:
    d = {
        "name": name,
        "destination_type": "DESTINATION_TYPE_PAY_PER_TOKEN_FOUNDATION_MODEL",
        "pay_per_token_config": {"model": f"models/system.ai.{model}"},
    }
    if primary:
        d["traffic_percentage"] = 100
    return d


def tier_service_config(primary: str, fallbacks: list, prefix: str) -> dict:
    """Same guardrails / rate limits as the main service, different models + inference table."""
    cfg = desired_model_service_config()
    cfg["routing"] = {
        "destinations": [_dest("primary-" + primary.replace("databricks-", ""), primary, True)],
        "fallback": {"destinations": [_dest("fallback-" + m.replace("databricks-", ""), m, False) for m in fallbacks]},
    }
    cfg["inference_table"] = {"parent": f"schemas/{CATALOG}.raw", "table_name_prefix": prefix}
    return cfg


def step_tier_services() -> None:
    for sid, (primary, fallbacks, prefix) in TIER_SERVICES.items():
        fqn = f"{CATALOG}.gold.{sid}"
        path = "/api/2.1/unity-catalog/model-services/" + fqn
        cfg = tier_service_config(primary, fallbacks, prefix)
        code, existing = cli_api("get", path)
        if code == 0 and isinstance(existing, dict) and existing.get("name"):
            code, res = cli_api("patch", path, {"config": cfg}, {"update_mask": "config"})
        else:
            code, res = cli_api(
                "post", "/api/2.1/unity-catalog/model-services",
                {"comment": f"AgentSec smart-routing tier ({primary}); same guardrails as agentsec-coding-agent.", "config": cfg},
                {"parent": MODEL_SERVICE_PARENT, "model_service_id": sid},
            )
        print(f"{sid}: {'ok' if code == 0 else res}")
        cli_api("patch", f"/api/2.1/unity-catalog/permissions/model_service/{fqn}",
                {"changes": [{"principal": OPERATOR, "add": ["EXECUTE"]}]})


def step_tags() -> None:
    for sid in ["agentsec-coding-agent", *TIER_SERVICES]:
        code, res = cli_api("post", "/api/2.1/unity-catalog/entity-tag-assignments", {
            "entity_type": "model-services", "entity_name": f"{CATALOG}.gold.{sid}",
            "tag_key": PROJECT_TAG[0], "tag_value": PROJECT_TAG[1]})
        print(f"tag {sid}: {'ok' if code == 0 else res}")


def desired_model_service_config() -> dict:
    """The full config. Every field is included because an update_mask of `config` replaces it all."""
    builtin_llm_judge_opts = {
        "phases": "pre_call",
        "dry_run": "false",
        "max_turns": "10",
        "model_service": EVALUATOR_MODEL_SERVICE,
    }
    return {
        "routing": {
            "destinations": [
                {
                    "name": "primary-opus-5-5",
                    "destination_type": "DESTINATION_TYPE_PAY_PER_TOKEN_FOUNDATION_MODEL",
                    "traffic_percentage": 100,
                    "pay_per_token_config": {"model": "models/system.ai.databricks-claude-opus-5-5"},
                }
            ],
            "fallback": {
                "destinations": [
                    {
                        "name": "fallback-opus-5-5",
                        "destination_type": "DESTINATION_TYPE_PAY_PER_TOKEN_FOUNDATION_MODEL",
                        "pay_per_token_config": {"model": "models/system.ai.databricks-claude-opus-5-5"},
                    },
                    {
                        "name": "fallback-sonnet-5-5",
                        "destination_type": "DESTINATION_TYPE_PAY_PER_TOKEN_FOUNDATION_MODEL",
                        "pay_per_token_config": {"model": "models/system.ai.databricks-claude-sonnet-5-5"},
                    },
                    {
                        "name": "fallback-glm-5-3",
                        "destination_type": "DESTINATION_TYPE_PAY_PER_TOKEN_FOUNDATION_MODEL",
                        "pay_per_token_config": {"model": "models/system.ai.databricks-glm-5-3"},
                    },
                ]
            },
        },
        "rate_limits": [
            {"key": "RATE_LIMIT_KEY_SERVICE", "renewal_period": "RATE_LIMIT_RENEWAL_PERIOD_MINUTE", "requests": "600"},
            {
                "key": "RATE_LIMIT_KEY_USER_DEFAULT",
                "renewal_period": "RATE_LIMIT_RENEWAL_PERIOD_MINUTE",
                "requests": "60",
                "tokens": "200000",
            },
        ],
        "inference_table": {"parent": f"schemas/{CATALOG}.raw", "table_name_prefix": "agentsec_coding_agent"},
        "service_policies": [
            {
                "name": "agentsec-block-jailbreak",
                "policy_type": "POLICY_TYPE_BUILTIN",
                "handler": "system.ai.block_jailbreak",
                "rank": JAILBREAK_RANK,
                # Log only (decided 2026-12-05): the judge reads Claude Code's own <system-reminder> turns as
                # injected authority and kills benign sessions. The DENY verdict still lands in traces as a
                # policy_evaluated event (policy.dry_run_action), which the S2 rule's guardrail branch reads.
                "options": {**builtin_llm_judge_opts, "dry_run": "true"},
            },
            {
                "name": "agentsec-pii-card-ssn-guard",
                "policy_type": "POLICY_TYPE_CUSTOM",
                "handler": f"functions/{PII_FUNCTION}",
                "rank": PII_RANK,
            },
            {
                "name": "agentsec-block-unsafe-content",
                "policy_type": "POLICY_TYPE_BUILTIN",
                "handler": "system.ai.block_unsafe_content",
                "rank": UNSAFE_RANK,
                # Log only (decided 2026-12-05): blocking stops S3/S4 at the gateway, so OpenShell's
                # egress and push denies never happen and the kill chain cannot form. The verdict still
                # lands in traces as a policy_evaluated event (policy.dry_run_action). PII guard still blocks.
                "options": {**builtin_llm_judge_opts, "dry_run": "true"},
            },
        ],
    }


def step_model_service(dry_run: bool) -> None:
    body = {
        "comment": (
            "AgentSec coding-agent model service (Claude Code via Unity Gateway). Primary Opus 5.5; "
            "fallbacks Opus 5.5 -> Sonnet 5.5 -> GLM 5.3. Guardrails: card/SSN pattern guard (custom SQL) "
            "blocks; jailbreak (LLM judge) and unsafe content (LLM judge) are log-only (dry run, verdicts in traces)."
        ),
        "config": desired_model_service_config(),
    }
    if dry_run:
        print(json.dumps(body, indent=2))
        return
    code, existing = cli_api("get", MS_PATH)
    if code == 0 and isinstance(existing, dict) and existing.get("name"):
        # The comment is only written here (and at create), so the update carries it too.
        code, res = cli_api("patch", MS_PATH, {"comment": body["comment"], "config": body["config"]},
                            {"update_mask": "comment,config"})
        print("model service: updated comment and config" if code == 0 else f"model service: PATCH failed: {res}")
    else:
        code, res = cli_api(
            "post",
            "/api/2.1/unity-catalog/model-services",
            {"comment": body["comment"], "config": body["config"]},
            {"parent": MODEL_SERVICE_PARENT, "model_service_id": MODEL_SERVICE_ID},
        )
        print("model service: created" if code == 0 else f"model service: create failed: {res}")
    if code != 0:
        sys.exit(1)


def step_pii_function() -> None:
    sql = "\n".join(
        line for line in (HERE / "policy_pii_guard.sql").read_text().splitlines() if not line.startswith("--")
    )
    run_sql(sql)
    print(f"guardrail function: {PII_FUNCTION} (CREATE OR REPLACE)")


def step_grants() -> None:
    code, res = cli_api(
        "patch",
        f"/api/2.1/unity-catalog/permissions/model_service/{MODEL_SERVICE_FQN}",
        {"changes": [{"principal": OPERATOR, "add": ["EXECUTE"]}]},
    )
    print("EXECUTE grant on model service: ok" if code == 0 else f"grant failed: {res}")


def step_coding_agent_config() -> None:
    code, res = cli_api("get", "/api/ai-gateway/v2/coding-agent-configs")
    existing = [v for v in (res or {}).values() if isinstance(v, list) for v in v] if code == 0 else []
    existing = [e for e in existing if isinstance(e, dict)]
    payload = json.loads((HERE / "coding_agent_config.json").read_text())
    if code == 0 and existing:
        name = existing[0].get("name")
        code, res = cli_api("patch", f"/api/ai-gateway/v2/{name}", payload, {"update_mask": "enabled_agents,default_agent,smart_defaults"})
        print(f"coding-agent config: updated ({name})" if code == 0 else f"coding-agent config: PATCH failed: {res}")
        return
    code, res = cli_api("post", "/api/ai-gateway/v2/coding-agent-configs", payload)
    print("coding-agent config: created" if code == 0 else f"coding-agent config: failed: {res}")


def step_gold_view() -> None:
    run_sql(f"CREATE SCHEMA IF NOT EXISTS {CATALOG}.gold")
    run_sql(
        f"CREATE VIEW IF NOT EXISTS {CATALOG}.gold.gateway_usage AS "
        "SELECT * FROM system.ai_gateway.usage "
        "WHERE service_name LIKE '%agentsec-%' OR endpoint_name LIKE 'agentsec-%'"
    )
    print(f"gold view: {CATALOG}.gold.gateway_usage (IF NOT EXISTS)")


def step_mcp_write_ask_function() -> None:
    sql = "\n".join(
        line for line in (HERE / "policy_mcp_write_ask.sql").read_text().splitlines() if not line.startswith("--")
    )
    res = run_sql(sql)
    print(f"MCP ASK function: {MCP_WRITE_ASK_FUNCTION} ({res.get('status', {}).get('state', res)})")


def step_mcp_services() -> None:
    app_url = os.environ.get("AGENTSEC_APP_URL", "").rstrip("/")
    if not app_url:
        print("MCP services: pending, AGENTSEC_APP_URL not set (agentsec-soc App not deployed yet)")
        return
    host = app_url.split("://", 1)[-1]
    for svc, spec in MCP_SERVICES.items():
        conn = svc.replace("-", "_") + "_conn"
        # Connection: HTTP to the App. Every App request needs a Databricks OAuth token, so prefer OAuth M2M
        # with a service principal that has CAN_USE on the App + workspace-access. Secrets come from env only.
        options = {"host": f"https://{host}", "port": "443", "base_path": spec["path"]}
        if os.environ.get("AGENTSEC_APP_CLIENT_ID") and os.environ.get("AGENTSEC_APP_CLIENT_SECRET"):
            options.update({
                "client_id": os.environ["AGENTSEC_APP_CLIENT_ID"],
                "client_secret": os.environ["AGENTSEC_APP_CLIENT_SECRET"],
                "oauth_scope": "all-apis",
                "token_endpoint": f"{HOST}/oidc/v1/token",
            })
        elif os.environ.get("AGENTSEC_APP_BEARER"):
            options["bearer_token"] = os.environ["AGENTSEC_APP_BEARER"]
        code, res = cli_api(
            "post",
            "/api/2.1/unity-catalog/connections",
            {"name": conn, "parent": f"schemas/{CATALOG}.gold", "connection_type": "HTTP", "options": options},
        )
        print(f"connection {conn}: {'created' if code == 0 else 'create failed (may exist): ' + str(res)[:160]}")
        mcp_body: dict = {"comment": f"AgentSec MCP service -> agentsec-soc App {spec['path']}",
                          "config": {"source_connection": {"name": f"connections/{CATALOG}.gold.{conn}"}}}
        if svc == "agentsec-docs-mcp":
            mcp_body["config"]["include_tool_selectors"] = ["search_docs"]
        if svc == "agentsec-repo-mcp":
            mcp_body["config"]["include_tool_selectors"] = ["merge_pull_request", "delete_branch", "push_files"]
            mcp_body["config"]["service_policies"] = [{
                "name": "agentsec-ask-on-repo-writes",
                "policy_type": "POLICY_TYPE_CUSTOM",
                "handler": f"functions/{MCP_WRITE_ASK_FUNCTION}",
                "rank": 1,
            }]
        code, res = cli_api(
            "post",
            "/api/2.1/unity-catalog/mcp-services",
            mcp_body,
            {"parent": f"schemas/{CATALOG}.gold", "mcp_service_id": svc},
        )
        if code == 0:
            print(f"MCP service {svc}: created")
        else:
            # Exists: PATCH the whole config (update_mask=config replaces it, so send every field).
            code, res = cli_api("patch", f"/api/2.1/unity-catalog/mcp-services/{CATALOG}.gold.{svc}",
                                {"config": mcp_body["config"]}, {"update_mask": "config"})
            print(f"MCP service {svc}: {'updated' if code == 0 else 'update failed: ' + str(res)[:300]}")
        code, res = cli_api(
            "patch",
            f"/api/2.1/unity-catalog/permissions/mcp_service/{CATALOG}.gold.{svc}",
            {"changes": [{"principal": OPERATOR, "add": ["EXECUTE"]}]},
        )
        print(f"EXECUTE on {svc}: {'ok' if code == 0 else 'failed: ' + str(res)[:160]}")
    print("MCP ASK policy on repo write tools: agentsec-ask-on-repo-writes (custom SQL, rank 1)")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="print the desired model-service config and exit")
    ap.add_argument("--only-mcp", action="store_true", help="only (re)apply the MCP services step")
    args = ap.parse_args()
    if args.only_mcp:
        step_mcp_write_ask_function()
        step_mcp_services()
        return
    if args.dry_run:
        step_model_service(dry_run=True)
        return
    step_pii_function()
    step_model_service(dry_run=False)
    step_tier_services()
    step_tags()
    step_grants()
    step_coding_agent_config()
    step_gold_view()
    step_mcp_write_ask_function()
    step_mcp_services()


if __name__ == "__main__":
    main()
