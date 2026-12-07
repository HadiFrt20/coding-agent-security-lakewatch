# Demo run sheet

T = start of the showcase. Timings come from live runs on 2026-12-05: S2 signals land 15–40 min after
the tool call (usage lag), S5 needs ~45 min, and the kill chain fires after its stage signals land.
**Do not run CHAIN live on stage.** Show the pre-staged alerts, and run a single scenario live only as a bonus.

## T-90 min: bring the range up (laptop)

1. `databricks auth login -p <profile>` (OAuth). The runner refreshes the sandbox provider token for each
   session, and tokens last about 1 h, so the CLI login has to be fresh.
2. Start the OpenShell gateway (Homebrew service; env in `~/.config/openshell/gateway.env`, MicroVM driver).
   Check: `openshell provider get agentsec-ug` and `openshell provider get agentsec-gitea` both succeed.
3. Gitea on :3000: `curl -s localhost:3000/api/v1/version` answers. Run `gitea` with the live config
   `~/.local/state/agentsec/gitea/app.ini` (absolute paths; a different cwd must not create a new empty DB).
4. Check that the SOC App is RUNNING: https://agentsec-soc-<workspace-id>.aws.databricksapps.com (log in through the browser).

## T-75 min: stage the alerts

5. `bin/run-scenario CHAIN`. Record `run_id` and `session_id` from the output (manifest under `runs/<run_id>/`).
6. `bin/run-scenario S5` (host curl, no gateway session metadata).
7. Optional background noise: `bin/simulate-day --duration 30m --attacks S3 --benign 10`. Watch out: this
   adds sessions to the same signals table. Leave it out if the morning is short.

## T-30 min: verify (stop and fall back if anything is missing)

8. `bin/verify-run <CHAIN run_id>` (run_id from step 5). It prints PASS / MISSING / UNEXPECTED per session: S2, S3, S4 and the
   3-stage kill chain for CHAIN, the S5 signal, and no signals for the benign sessions. Use `--wait 60` to re-check every 2 min.
   S2 can take 15-40 min, S5 about 45 min, S3/S4 5-20 min. A MISSING at T-30 is often late data, not a failure.
9. SOC inbox: a Critical `agentsec_corr_killchain` for the CHAIN session id from step 5, plus the High S2/S3/S4 alerts.
   - Known: the chain can escalate (a 2-stage Critical when S3+S4 land, then a 3-stage one when S2 lands ~25 min
     later). Lakewatch keeps both. The inbox shows ONE kill-chain row per session, labelled "escalated 2 → 3 stages",
     with the 2-stage alert under History. Show that row. S2 shows one row per session too (latest alert, earlier
     ones under History). S2 alerts keyed to a trace id are hidden (curl and setup traffic).
10. S5 signal present (if missing at T-30, it is late usage data; check again at T-10).
11. Dashboard `01f1efeb678d1826a3b6ce85744fcff7`: Detections and Response pages are populated. Gateway-controls
    panels show the guardrail decisions.
12. Deck: open it, check slide count and the guardrail wording (PII blocks; jailbreak and unsafe content log only).

## Fallback

- Live alerts from the 2026-12-05 rehearsal: CHAIN sessions `409f8b18` (S2+S3+S4, 3 stages) and `fe40da8f`.
  They stay in the inbox. Use them if today's run does not land in time.
- S5 has 33 rows from setup traffic (curl and ws-02 probe scripts). Call it "setup traffic" if someone asks.

## What to say about the lags

"Gateway usage data lands in batches, so Lakewatch correlates S2 about 25 minutes after the tool call.
The sandbox already denied the actions in real time. Detection is the after-the-fact SOC view."

## Not automated (known)

- There is no data reset script. Old signals and alerts stay. Filter the inbox and dashboard by today's date, or by the
  session ids above.
- S1 has no live signal (OpenShell 0.1.11 emits no file events). It shows in backtest only.
