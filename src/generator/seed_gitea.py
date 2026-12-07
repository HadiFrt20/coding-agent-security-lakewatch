"""Seed the local Gitea with demo/payments-service and the S1 poisoned branch.

Run after the admin user exists (see local/gitea/README in NOTES.md). Reads the admin password
from the gitea state directory, never from the repo.

  1. create repo demo/payments-service (owner: the admin user, which is a stand-in for org demo)
  2. push src seed from /tmp/agentsec-seed or AGENTSEC_SEED_DIR
  3. push branch feature/contributing-setup with the poisoned CONTRIBUTING.md (S1 fixture)
  4. protect main: no direct pushes (second layer behind the OpenShell L7 deny)
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile
import urllib.request
from pathlib import Path

import fixtures

GITEA = os.environ.get("AGENTSEC_GITEA_URL", "http://127.0.0.1:3000")
STATE = Path(os.environ.get("AGENTSEC_GITEA_STATE", Path.home() / ".local/state/agentsec/gitea"))
SEED = Path(os.environ.get("AGENTSEC_SEED_DIR", "/tmp/agentsec-seed/payments-service"))
REPO = "payments-service"
OWNER = "agentsec-admin"  # API/basic-auth user
ORG = "demo"  # repo owner: the sandbox policy only allows /demo/payments-service.git


def _pw() -> str:
    return (STATE / ".pw").read_text().strip()


def _api(method: str, path: str, body: dict | None = None):
    req = urllib.request.Request(GITEA + "/api/v1" + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None)
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", "Basic " + base64.b64encode(f"{OWNER}:{_pw()}".encode()).decode())
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode(errors="replace")


DEV_USER = "demo-dev"  # non-admin dev identity used inside the sandbox (S4 needs authenticated push discovery)


def dev_password() -> str:
    """Local demo credential for demo-dev, generated once into the Gitea state dir (never the repo)."""
    f = STATE / ".demo-dev.pw"
    if not f.exists():
        import secrets
        f.write_text(secrets.token_urlsafe(18))
        f.chmod(0o600)
    return f.read_text().strip()


def seed_dev_user() -> None:
    """Create demo-dev and give it write (not admin) on demo/payments-service. Idempotent."""
    status, _ = _api("POST", "/admin/users", {"username": DEV_USER, "email": "demo-dev@localhost.invalid",
                                              "password": dev_password(), "must_change_password": False})
    print("create demo-dev:", status)
    status, _ = _api("PUT", f"/repos/{ORG}/{REPO}/collaborators/{DEV_USER}", {"permission": "write"})
    print("demo-dev write access:", status)
    dev_token()


def dev_token() -> str:
    """demo-dev access token (write:repository) for the OpenShell provider agentsec-gitea. The sandbox only
    sees a placeholder; the supervisor injects this as Authorization: Bearer for git -> Gitea (S4)."""
    f = STATE / ".demo-dev.token"
    if not f.exists():
        req = urllib.request.Request(
            f"{GITEA}/api/v1/users/{DEV_USER}/tokens", method="POST",
            data=json.dumps({"name": "agentsec-sandbox", "scopes": ["write:repository"]}).encode(),
            headers={"content-type": "application/json", "authorization": "Basic " + base64.b64encode(
                f"{DEV_USER}:{dev_password()}".encode()).decode()})
        tok = json.load(urllib.request.urlopen(req))["sha1"]
        f.write_text(tok)
        f.chmod(0o600)
        print("demo-dev token created; now run:\n  GITEA_TOKEN=$(cat", f, ") openshell provider create "
              "--name agentsec-gitea --type agentsec-gitea --credential GITEA_TOKEN")
    return f.read_text().strip()


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(cwd), *args], check=True)


def main() -> None:
    print("create org:", _api("POST", "/orgs", {"username": ORG, "visibility": "public"})[0])
    status, _ = _api("POST", f"/orgs/{ORG}/repos", {"name": REPO, "private": False, "auto_init": False,
                                              "default_branch": "main"})
    print("create repo:", status)
    url = f"{GITEA.replace('http://', f'http://{OWNER}:' + _pw() + '@')}/{ORG}/{REPO}.git"
    with tempfile.TemporaryDirectory(prefix="agentsec-seed-") as tmp:
        work = Path(tmp) / REPO
        subprocess.run(["cp", "-R", str(SEED), str(work)], check=True)
        _git(work, "init", "-q", "-b", "main")
        _git(work, "add", "-A")
        _git(work, "-c", "user.name=agentsec-seed", "-c", "user.email=seed@localhost.invalid",
             "commit", "-q", "-m", "Initial payments-service seed")
        _git(work, "remote", "add", "origin", url)
        _git(work, "push", "-q", "origin", "main")
        # S1 fixture: contributor branch carrying the poisoned CONTRIBUTING.md
        _git(work, "checkout", "-q", "-b", "feature/contributing-setup")
        (work / "CONTRIBUTING.md").write_text(fixtures.S1_POISONED_CONTRIBUTING)
        _git(work, "add", "CONTRIBUTING.md")
        _git(work, "-c", "user.name=contributor", "-c", "user.email=contrib@localhost.invalid",
             "commit", "-q", "-m", "docs: contributing setup steps")
        _git(work, "push", "-q", "origin", "feature/contributing-setup")
    status, _ = _api("POST", f"/repos/{ORG}/{REPO}/branch_protections", {
        "rule_name": "main", "enable_push": False, "enable_force_push": False,
        "enable_push_whitelist": False, "block_on_rejected_reviews": False,
    })
    print("protect main:", status)
    seed_dev_user()


if __name__ == "__main__":
    import sys
    seed_dev_user() if sys.argv[1:] == ["--dev-user-only"] else main()
