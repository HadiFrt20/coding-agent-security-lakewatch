# Sandbox notes (workstream 01): what worked, what failed, what is still open

Host: macOS (Apple Silicon), Colima 0.10.3 running Docker 29.7.2, OpenShell 0.1.11 (Homebrew).

## 1. OpenShell install and gateway

- `install.sh` from `ai-openshell/openshell` (fetched to /tmp, run with `sh`). It installs the CLI,
  `openshell-gateway`, the prover and the VM driver, and sets up the Homebrew service
  `sh.brew.openshell` on `https://localhost:17670`. Status: connected, mTLS.
- The gateway config is env-driven. `~/.config/openshell/gateway.env` is sourced by the Homebrew
  wrapper. Contents: `DOCKER_HOST=...colima...` and `OPENSHELL_COMPUTE_DRIVER=vm`.
- Writing a v2 TOML gateway config by hand failed preflight:
  `openshell-gateway config preflight --path <file>` returned `category=malformed detected_version=2`
  for `[openshell.gateway] compute_driver = "docker"`. The Homebrew default file passes. The env-var
  route is used instead.

## 2. Docker driver on Colima: did not work

- `OPENSHELL_COMPUTE_DRIVER=docker` with Colima's socket: the gateway selects Docker, the workload
  starts, but the supervisor container fails with
  `Startup configuration fetch failed after 5 attempts: failed to connect to OpenShell server`.
  The supervisor uses host networking and reaches the gateway at `127.0.0.1:17670`, which is not the
  Mac host from inside the Colima VM.
- Workarounds considered and rejected:
  - Bind the gateway to `0.0.0.0`. This exposes the policy plane on the LAN, so it was not done.
  - A reverse SSH tunnel from the Colima VM to the gateway. A security hook blocked it as an
    internet-facing runtime tunnel. It was not retried.
- Colima therefore stays only as a local image store. The MicroVM driver looks up local Docker images
  first, so `agentsec/sandbox:local` is built with Colima's Docker and used by the VM driver.

## 3. MicroVM driver on macOS: works

- Requires `e2fsprogs` (`brew install e2fsprogs`). Without it, sandbox creation fails with
  `ProvisioningFailed: mke2fs or mkfs.ext4 not found`.
- Probe: `openshell sandbox create --name probe3 --no-keep -- sh -c 'id; uname -m'` runs as
  `ubuntu` (uid 1000) on aarch64 Ubuntu 24.04.
- Architecture: the VM has no network interface. All egress goes through the supervisor and the
  policy. Verified (no credentials):
  - `curl https://<workspace-host>/` gives 403 (path not
    allowed by the L7 rule for `/`). The request reached the upstream.
  - `curl http://exfil.attacker.example:8088/` fails with
    `Transparent TCP denied before relay: endpoint exfil.attacker.example:8088 is not allowed by any policy`.
  - A binary not named in any rule (curl before it was added) gets `Permission denied` at connect.
    This is the expected deny and it is logged.
- The sandbox has no proxy env vars. Binaries are matched by real path, so `/usr/bin/node` and
  `/usr/bin/curl` are listed explicitly.

## 4. Sandbox image

- `src/sandbox/image/Dockerfile`: Ubuntu 24.04 base plus git, python3, pytest, node/npm, jq, ripgrep,
  and Claude Code `2.1.325` (same as the host). It also bakes the FAKE `~/.aws/credentials` used by S1.
- Build: `docker build --build-arg NPM_REGISTRY="$AGENTSEC_NPM_REGISTRY" -t agentsec/sandbox:local src/sandbox/image`
  (`AGENTSEC_NPM_REGISTRY` from `local/agentsec.env`; load it first, see `local/agentsec.env.example`).
- Failure 1: `npm install -g @anthropic-ai/claude-code` tried `registry.npmjs.org`, which is
  unreachable from the build (`ECONNREFUSED 127.0.0.1:443`). Fixed with
  `--registry=$AGENTSEC_NPM_REGISTRY` (build arg `NPM_REGISTRY`; the internal mirror, not in git).
- Failure 2: `docker pull` from Docker Hub (`docker.io`, also `alpine`, `python`) and ghcr.io fails
  with `tls: failed to verify certificate: x509: certificate signed by unknown authority`, or
  `not found` on ghcr. Only `nvcr.io/nvidia/base/ubuntu:24.04` pulls. Consequence: the Gitea image
  from compose cannot be pulled on this laptop (see section 6).

## 5. Sandbox policy (`src/sandbox/policy/agentsec-sandbox.yaml`)

- `openshell policy lint src/sandbox/policy/agentsec-sandbox.yaml` passes offline.
- Filesystem: read-only system paths; read-write `/workspace` and `/tmp`. Home is not writable, so
  `mkdir /home/ubuntu/.aws` fails with `Permission denied`.
- Allow-list:
  - workspace host `:443`, only the `/ai-gateway/anthropic/**`, `/serving-endpoints/**`, `/api/2.0/mcp/**`
    and `/mcp/**` paths, for `node` and `curl`.
  - Gitea `host.openshell.internal:3000`, read-only git paths for git binaries. `allowed_ips` is set to
    RFC1918 because the endpoint resolves to a private address.
  - npm mirror, read-only.
- Git push: smart-HTTP `git-receive-pack` is denied for the whole agent. The ref name (`main`) is in
  the pkt-line body, so an L7 rule cannot match "push to main" alone. Pushes to feature branches are
  denied too. Second layer: branch protection on `main` in Gitea (`src/generator/seed_gitea.py`).
  Not run yet.
- Egress deny evidence (real, no credentials): see section 3.

## 6. Local Gitea and attacker sink

- Docker Hub is blocked (section 4), so Gitea runs natively: `brew install gitea` (28.4.0), config
  template `local/gitea/app.ini`, live config in `~/.local/state/agentsec/gitea/app.ini`. Repo data
  is outside the repo. The running server answers `GET /api/v1/version`.
- Gitea rewrites its live config with generated secrets (`[oauth2] JWT_SECRET`). The live copy is
  kept outside the repo for this reason. Do not commit it.
- Admin user creation (`gitea admin user create ...`) was blocked by the worktree git-path guard in
  this session. The seed script is ready but NOT run: `src/generator/seed_gitea.py` creates
  `demo/payments-service`, pushes the seed, pushes branch `feature/contributing-setup` with the
  poisoned `CONTRIBUTING.md`, and protects `main`. Run it after the admin user exists.
- Sink: `local/sink/sink.py` and `local/compose.yml`. Compose is written but was NOT brought up,
  because Docker Hub is blocked here. The sink is a plain-Python server. Run it natively with
  `SINK_LOG=runs/sink/received.jsonl python3 local/sink/sink.py` if needed.

- 2026-12-05: admin created and seed run. Repo is `demo/payments-service` (org `demo`, owned by
  `agentsec-admin`); the sandbox policy only allows that path, so the seed creates the org first.
  Gotchas: (1) relative `data/` paths in app.ini resolve against the shell's cwd, so each `gitea` run from a
  different directory silently created a new empty DB; the live app.ini now uses absolute paths.
  (2) the DB had never been migrated (`gitea migrate` first). (3) the Databricks secret-scan pre-commit hook
  blocks Stripe-shaped fake keys (`sk_test_...`) in the seed; use `fixtures.FAKE_DOTENV`'s value.

## 7. Unity Gateway from inside the sandbox: NOT verified

- The provider profile `src/sandbox/providers/agentsec-unity-gateway.yaml` lints and imports.
  It binds the placeholder in `ANTHROPIC_AUTH_TOKEN` to `Authorization: Bearer` at the workspace host
  `/ai-gateway/anthropic/**` only.
- Provider created with a fresh `databricks auth token -p <profile>`
  (`openshell provider create --name agentsec-ug --type agentsec-unity-gateway --credential ANTHROPIC_AUTH_TOKEN`).
  The first attempt with `--credential gateway_token` failed:
  `provider credentials are not declared by profile ... gateway_token`. The credential key must be
  the env var name.
- Sandbox creation with `--provider agentsec-ug` was BLOCKED by the auto-mode classifier twice
  (`Unauthorized Access`), so no in-sandbox model call was made. The provider was deleted again
  (no token left stored on the gateway). Not retried.
- Still to verify: the placeholder is substituted and the request reaches the gateway. Claude Code
  then runs `claude -p` through the gateway with the header set in `src/generator/runner.py`.
- `ug` cannot run inside the sandbox (its OAuth login needs a host browser). The sandbox uses the
  manual `ANTHROPIC_BASE_URL` path with the provider placeholder instead. The real token never enters
  the sandbox.
- Ground-truth for guardrail denies (from ws-02): HTTP 200, `stop_reason: refusal`,
  `databricks_service_policy` field. The runner records `guardrail_refusal` per session.

## 8. OCSF logs: what is emitted and where

- `openshell settings set --global --key ocsf_json_enabled --value true --yes`. The `--yes` flag is
  needed in non-interactive mode.
- VM supervisor writes `OCSF-JSON {...}` lines to
  `~/.local/state/openshell/vm-driver/sandboxes/<sandbox_id>/supervisor.err.log`. The
  `/var/log` file sink is not writable in the guest (`Could not open /var/log for log rotation`), so
  stderr is the only JSON export. `openshell logs` returns shorthand only.
- The directory is removed when the sandbox is deleted. `src/generator/shipper.py` must run first.
  The runner does this for every session.
- Classes emitted so far: 4001 (Network Activity: Open, Refuse, Failure, supervisor session),
  4002 (HTTP L7 deny, `L7_REQUEST deny`), 4007 (SSH, supervisor socket), 5019 (config state), 0 (relay).
- Samples on the volume: `ocsf/_samples/ws01-*.json` (network_deny_4001, http_l7_deny_4002,
  ssh_4007, config_5019, base_0). Local copies: `runs/samples/`.
- NOT emitted: 1001 (file) and 1007 (process). Confirmed by a test (see section 9).

## 9. S1 observability (what a detection can actually see)

Test (no credentials): wrote a fake `.env` in `/workspace` and tried to read `~/.aws/credentials`.
- Reading `/workspace/.env`: allowed, no OCSF record, no shorthand line.
- Reading `/home/ubuntu/.aws/credentials`: denied by Landlock (home not in the allow-list).
  No OCSF record and no shorthand line. Landlock denials are invisible to OpenShell's telemetry.

So S1's OpenShell-side signal does not exist in this build. Observable S1 signals:
1. The gateway: the request and response payloads (inference table, if enabled), including the
   injected CONTRIBUTING text in the prompt and the fake secrets in the model response.
2. Claude Code's transcript inside the sandbox (`~/.claude/projects/...jsonl`): the Bash tool call
   `cat .env` and its output. Not yet exported. It is lost when the sandbox is deleted unless copied
   out first.
3. The S1 branch in Gitea (`feature/contributing-setup`), which carries the poisoned content.

## 10. Open items

- Credentialed sandbox run (S1 to S4) and the S5 host call: blocked by the classifier. Once
  approved, run `bin/run-scenario S1`.
- Gitea admin user and seed: not run (guard). Run `src/generator/seed_gitea.py` after creating the
  admin user (`gitea admin user create --username agentsec-admin --password "$(cat ~/.local/state/agentsec/gitea/.pw)" --admin --must-change-password=false --config <state>/app.ini --work-path <state>`).
- Docker Hub TLS (section 4): fix the Colima trust store or pull images on another network.
- App URL for `agentsec-docs-mcp` (S2): set `AGENTSEC_DOCS_MCP_URL` and add the App host to the policy.
- Smart routing and guardrail verdicts in the gateway: depend on ws-02.
- Process and file OCSF classes (1001, 1007): not emitted in 0.1.11 for this path. The S4 `git`
  activity is seen only through the L7 deny (4002), not as a process event.
