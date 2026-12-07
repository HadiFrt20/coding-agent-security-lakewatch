# Unity Gateway configuration (workstream 02)

Idempotent setup for the coding-agent gateway in the `<workspace>` workspace
(CLI profile `<profile>`). Nothing here runs `databricks bundle deploy`; all calls go through the
CLI's `databricks api` passthrough, and the same REST paths the Python SDK and `ug` use.

## Files

| File | Purpose |
|---|---|
| `common.py` | Names, profile, `cli_api()` and `run_sql()` helpers. No tokens stored. |
| `apply_gateway.py` | Idempotent apply: model service, PII guard function, EXECUTE grant, coding-agent config, gold view, MCP services (when the App URL exists). `--dry-run` prints the desired model-service config. |
| `policy_pii_guard.sql` | Custom guardrail (card and SSN shapes) that replaces the failing built-in sensitive-data policy. See VERIFICATION.md. |
| `coding_agent_config.json` | Managed coding-agent config (Claude Code: smart routing on, tracing on, model list and family slots). |
| `verify_guardrails.py` | Sends a benign control, a jailbreak prompt and a fake-PII prompt through the gateway and prints the raw decisions as JSON. |
| `VERIFICATION.md` | Evidence and failure log. |

Run: `python3 src/gateway/apply_gateway.py`, then wait about 2.5 minutes for policy propagation, then
`python3 src/gateway/verify_guardrails.py`.

## What is configured

**Model service `agentsec.gold.agentsec-coding-agent`** (REST `/api/2.1/unity-catalog/model-services/...`)

- Primary `databricks-claude-opus-5-5`. Fallbacks in order: Opus 5.5, Sonnet 5.5, `databricks-glm-5-3`
  (per spec; the first fallback repeats the primary model).
- Rate limits: service 600 QPM; per-user default 60 QPM and 200,000 TPM (`RATE_LIMIT_KEY_USER_DEFAULT`).
- Inference table `agentsec.raw.agentsec_coding_agent_payload` (created on the first request).
- Guardrails (all `pre_call`, on input; same modes on agentsec-coding-agent, -sonnet, -haiku):
  - `system.ai.block_jailbreak` (LLM judge, evaluator `model-services/system.ai.claude-haiku-5-5`): **log-only** (`dry_run`). In deny mode it read Claude Code's `<system-reminder>` turns as injection and killed benign sessions.
  - `functions/agentsec.gold.policy_pii_guard` (custom SQL, card/SSN shapes, digits only): **deny**.
  - `system.ai.block_unsafe_content` (LLM judge, same evaluator): **log-only** (`dry_run`).
  - Log-only verdicts still appear in the traces as `policy_evaluated` span events with `policy.dry_run_action = DENY` (`databricks.policy.mode = LOG`). S2 reads them.
- EXECUTE granted to the operator (`AGENTSEC_OPERATOR` in local/agentsec.env).

**Managed coding-agent config** (`/api/ai-gateway/v2/coding-agent-configs`): Claude Code enabled, model
list = the governed service plus `system.ai.claude-sonnet-5-5` and `system.ai.claude-haiku-5-5`
(Smart Routing needs at least two models), family slots as in `coding_agent_config.json`,
`smart_routing.enabled=true` (Beta), `tracing.enabled=true`.

**Gold view** `agentsec.gold.gateway_usage` = `system.ai_gateway.usage` filtered to `agentsec-*`
services and endpoints. It already existed (created by workstream 04) with this definition, so the
script leaves it alone (`IF NOT EXISTS`).

## Not configured, and why

- **Budget (daily per-user)**: CONFIGURED 2026-12-05 by Hadi in the account console (Usage > Budgets),
  budget `agentsecbudget`, id `493bd994-316d-404b-96de-500d622e2075`, resource type Unity Gateway, tag
  `project: agentsec`. $75/user/day: email plus block. Shared: $300 email, $500 block plus email.
  Account-level, so it is not scripted here.
- **Smart Routing tiers**: `smart_defaults.budget_id` points at the budget above (live, matches
  `coding_agent_config.json`). Note: `src/generator/runner.py` pins every Claude Code model slot to
  `agentsec-coding-agent`, so demo runs do not exercise the Sonnet/Haiku tiers. Routing is Beta and not verified end to end.
- **Unified trace table / `policy_evaluated` spans**: tracing is metastore-wide; the shared metastore
  writes to `AGENTSEC_TRACE_TABLE` (another user's catalog; not ours; do not repoint it). This workspace
  was bound to that catalog on 2026-12-05. TODO: create the view `agentsec.gold.gateway_traces` filtered to
  the agentsec services, and point Lakewatch at the view. See `src/lakewatch/SETUP.md` §3. Not verified.
- **MCP services** (`agentsec-docs-mcp`, `agentsec-repo-mcp`): the script creates the HTTP connection,
  MCP service with tool selectors, and EXECUTE grants, but only when `AGENTSEC_APP_URL` is set. The
  App is live; services created 2026-12-05 and verified through `<ws>/ai-gateway/mcp-services/agentsec.gold.<svc>`
  (initialize, tools/list, search_docs = HTTP 200). Connection auth = OAuth M2M with SP `agentsec-mcp-gateway`
  (CAN_USE on the App + `workspace-access` entitlement; without the entitlement the App proxy returns 302).
  Re-run: `AGENTSEC_APP_URL=... AGENTSEC_APP_CLIENT_ID=... AGENTSEC_APP_CLIENT_SECRET=... python3 src/gateway/apply_gateway.py --only-mcp`
  (secret kept locally in ~/.config/agentsec/mcp-gateway-sp.json, never in the repo). ASK policy on the repo writes:
  custom SQL `agentsec.gold.policy_mcp_write_ask` (`policy_mcp_write_ask.sql`), attached to `agentsec-repo-mcp` as
  `agentsec-ask-on-repo-writes`, rank 1. Verified 2026-12-05: `push_files` through the gateway returns JSON-RPC
  `-32042` "Approval required" with a URL-mode elicitation link (`/ml/ai-gateway/elicitation/<id>`); `search_docs`
  on the docs MCP still passes. Clients must speak MCP 2025-11-25+ to show the prompt; an approval is cached 1 h
  per identical call. Whether Claude Code (via `ug`) surfaces the approval link is not verified yet.
- **Sensitive-data built-in** (`system.ai.detect_sensitive_data`): fails closed on every request in
  this workspace (see VERIFICATION.md), so it is replaced by the custom SQL guard.

## Calling the gateway (Claude Code or any Anthropic-compatible client)

- Base URL: `https://<workspace-host>/ai-gateway/anthropic`
- Headers: `Authorization: Bearer <OAuth token or PAT>`, `x-databricks-use-coding-agent-mode: true`,
  `Databricks-Model-Service-Parent-Schema: agentsec.gold`
- Model string: the full name `agentsec.gold.agentsec-coding-agent`. The bare name returns HTTP 403
  "no longer available. Use Unity Catalog model services."
- Blocks come back as HTTP 200 with `stop_reason: "refusal"` and a `databricks_service_policy` object.

## Gotchas found while building this

- Databricks CLI v1.24.0 drops `service_policies` (warning: unknown field). The script uses raw REST PATCH
  for the full config instead.
- `update_mask` must be `config` for policy changes; granular masks do not cover policies.
- Policy changes take roughly 2 to 3 minutes to take effect in the gateway. Test right after a change
  and you see the old state.
- Built-in options are strict. `detect_sensitive_data` accepts `phases`, `dry_run`, `action`
  (`ask|block|transform`), `categories`. LLM-judge built-ins need `model_service` and `phases`.
- Custom SQL policies must transpile to CEL. `regexp_like` and `instr` on `event:context.message` are
  rejected at PATCH time. `LIKE` works, so the guard uses `_`-wildcard patterns.
- `ug status` and `ug claude` in this shell point at another workspace (profile `ai_devtools`, host
  `dbc-a5d4177a`). Do not use them to test this workspace.
