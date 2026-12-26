#!/usr/bin/env python3
"""Repo Guardian — personal agent for Fly.io Hack-mas 2026.

Lives on a Sprite, audits a GitHub repo through the Sprites GitHub
connector (key stays off the Sprite) and returns a verifiable
"agent-ready" receipt: deterministic checks with evidence, plus a
SHA-256 hash over inputs and findings.

Connector access (Sprites gateway, no Authorization header):
  http://sprite.internal/v1/gateway/github/<connection_id>/<path>
Connection id is discovered with `sprite-env connectors find github`
and passed via env GITHUB_CONNECTION_ID. Outside a Sprite (local dev)
it falls back to the public GitHub API without a token, and says so
in the receipt — it never fakes a connector call.
"""
import base64
import hashlib
import json
import os
import re
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

GATEWAY = "http://sprite.internal/v1/gateway/github"

# GitHub owner/repo names: alphanumerics, hyphen, underscore, dot.
# Anything else (slashes, "..", query chars) is path injection into
# the connector gateway and must never reach fetch().
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")


def valid_slug(owner, repo):
    return bool(_SLUG.match(owner or "") and _SLUG.match(repo or "")
                and ".." not in owner and ".." not in repo)


def fetch(path, timeout=15):
    """GET a GitHub API path via the Sprites connector if available."""
    conn = os.environ.get("GITHUB_CONNECTION_ID", "").strip()
    if conn:
        url = f"{GATEWAY}/{conn}{path}"
        via = "sprites-connector"
    else:
        url = f"https://api.github.com{path}"
        via = "public-api-fallback"
    req = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "repo-guardian-hackmas",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8")), via
    except urllib.error.HTTPError as e:
        return e.code, {}, via
    except Exception as e:  # network, DNS, timeout
        return 0, {"error": str(e)}, via


COMMAND_PATTERNS = {
    "build": r"(npm run build|make (build|all|install)\b|go build|cargo build|mvn package|gradle build|\./gradlew)",
    "test": r"(npm (run )?test|pytest|go test|cargo test|make test|mvn test|jest|vitest)",
    "lint": r"(eslint|ruff|flake8|golangci-lint|cargo clippy|prettier|npm run lint|make lint)",
}


REMEDIATION = {
    "readme": "Add a README with what the project does and how to run it.",
    "build-command-in-readme": "Document the exact build command in the README.",
    "test-command-in-readme": "Document the exact test command in the README.",
    "lint-command-in-readme": "Document the exact lint command in the README.",
    "license": "Add a LICENSE file so agents know the reuse terms.",
    "ci": "Add a CI workflow under .github/workflows/ that runs the tests.",
    "examples": "Add a runnable example under examples/.",
    "tests-in-tree": "Add tests an agent can run before and after a change.",
    "description": "Set the GitHub repo description in one sentence.",
    "agent-instructions": "Add AGENTS.md (draft included in this receipt).",
    "contributing": "Add CONTRIBUTING.md with setup, branch and PR rules.",
    "lockfile": "Commit the dependency lockfile so installs are reproducible.",
    "security-policy": "Add SECURITY.md so agents know where to report vulnerabilities instead of filing public issues.",
    "issue-templates": "Add .github/ISSUE_TEMPLATE/ so bug reports arrive with reproduction steps.",
    "not-archived": "Repo is archived (read-only): unarchive it or point agents at the active successor before they waste work on PRs that can never merge.",
    "topics": "Add GitHub topics so agents and humans can discover what the repo is for.",
    "pr-template": "Add .github/pull_request_template.md so agent PRs arrive with tests-run and risk sections filled in.",
    "reproducible-env": "Add a Dockerfile, .devcontainer/ or docker-compose file so an agent can reproduce the environment without guessing versions.",
    "codeowners": "Add .github/CODEOWNERS so an agent PR requests review from the right owners instead of stalling unassigned.",
    "dependency-updates": "Add .github/dependabot.yml or a Renovate config so dependency updates arrive as reviewable PRs instead of silent rot an agent inherits.",
    "no-committed-env": "Remove the committed .env file from the repo, rotate any secret it held, and commit only .env.example with placeholder names.",
    "gitignore": "Add a .gitignore covering .env, build output and local caches so an agent cannot commit secrets or generated files by accident.",
    "no-committed-private-keys": "Remove committed private keys / credential files from the repo and history, rotate them, and load secrets from the environment or a secret manager.",
    "pre-commit-hooks": "Add .pre-commit-config.yaml (or .husky/) so formatting/lint/secret checks run before an agent commit lands, not only in CI after it.",
    "runtime-version-pinned": "Pin the runtime version (.nvmrc, .python-version, .tool-versions, mise.toml or rust-toolchain.toml) so an agent builds with the version CI uses, not whatever happens to be installed.",
}

# Severity: not every gap costs an agent the same. Blocking gaps stop
# work landing at all; polish gaps only slow discovery. Fixes are
# returned in this order so the first fix is always the one to do.
SEVERITY = {
    "not-archived": "blocking", "readme": "blocking",
    "no-committed-env": "blocking",
    "test-command-in-readme": "blocking", "ci": "blocking",
    "tests-in-tree": "blocking",
    "build-command-in-readme": "important",
    "agent-instructions": "important", "license": "important",
    "lockfile": "important", "reproducible-env": "important",
    "security-policy": "important", "codeowners": "important",
    "contributing": "important",
    "lint-command-in-readme": "polish", "examples": "polish",
    "description": "polish", "issue-templates": "polish",
    "topics": "polish", "pr-template": "polish",
    "dependency-updates": "polish", "gitignore": "important",
    "no-committed-private-keys": "blocking",
    "pre-commit-hooks": "polish",
    "runtime-version-pinned": "important",
}
_SEV_ORDER = {"blocking": 0, "important": 1, "polish": 2}

LOCKFILES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml",
             "poetry.lock", "Pipfile.lock", "uv.lock", "Cargo.lock",
             "go.sum", "Gemfile.lock", "composer.lock")


def remediate(owner, repo, meta, findings, gaps, ci, examples, tests, extra=()):
    """Concrete fix list + AGENTS.md draft built ONLY from evidence
    already verified in this audit. Commands not found stay as TODO;
    nothing is invented for the draft."""
    remediation = sorted(
        ({"gap": g, "fix": REMEDIATION[g],
          "severity": SEVERITY.get(g, "important")} for g in gaps),
        key=lambda x: _SEV_ORDER[x["severity"]])
    found = {f["check"]: f["evidence"] for f in findings if f["pass"]}

    def command(kind):
        ev = found.get(f"{kind}-command-in-readme", "")
        return ev.removeprefix("found: ") if ev.startswith("found: ") else None

    lines = [f"# {owner}/{repo}", ""]
    if meta.get("description"):
        lines += [meta["description"], ""]
    lines += ["## Commands (verified in README)", ""]
    for kind in ("build", "test", "lint"):
        cmd = command(kind)
        lines.append(f"- {kind}: `{cmd}`" if cmd
                     else f"- {kind}: TODO — not discoverable in README, verify before use")
    lines += ["", "## Verified in tree", ""]
    lines.append(f"- CI: `{ci[0]}`" if ci else "- CI: none found")
    lines.append(f"- Example: `{examples[0]}`" if examples else "- Example: none found")
    lines.append(f"- Tests: `{tests[0]}`" if tests else "- Tests: none found")
    for label, found in extra:
        lines.append(f"- {label}: `{found[0]}`" if found else f"- {label}: none found")
    lines += ["", "Generated by Repo Guardian from audited evidence only.", ""]
    return remediation, "\n".join(lines)


def audit(owner, repo, fetcher=fetch):
    if not valid_slug(owner, repo):
        return {"ok": False, "error": "invalid owner/repo", "via": "rejected"}
    status, meta, via = fetcher(f"/repos/{owner}/{repo}")
    if status == 404:
        return {"ok": False, "error": "repo not found", "via": via}
    if status == 403:
        return {"ok": False, "error": "connector/API returned 403 (permission or rate limit)", "via": via}
    if status != 200:
        return {"ok": False, "error": f"unexpected status {status}", "via": via}

    branch = meta.get("default_branch", "main")
    _, tree, _ = fetcher(f"/repos/{owner}/{repo}/git/trees/{branch}?recursive=1")
    paths = [t["path"] for t in tree.get("tree", []) if t.get("type") == "blob"]
    tree_truncated = bool(tree.get("truncated"))

    _, readme, _ = fetcher(f"/repos/{owner}/{repo}/readme")
    readme_text = ""
    # Prefer the base64 body returned through the connector: the audit
    # then never leaves the gateway for a raw download_url (which would
    # bypass the connector and fail on private repos). Cap the decode
    # so a huge README cannot blow up the Sprite.
    if readme.get("encoding") == "base64" and readme.get("content"):
        try:
            raw = base64.b64decode(readme["content"], validate=False)
            readme_text = raw[:512_000].decode("utf-8", "replace")
        except Exception:
            readme_text = ""

    findings = []

    def check(name, passed, evidence):
        findings.append({"check": name, "pass": bool(passed), "evidence": evidence})

    check("readme", bool(readme_text), "README fetched" if readme_text else "no README content")
    for kind, pat in COMMAND_PATTERNS.items():
        m = re.search(pat, readme_text, re.I)
        check(f"{kind}-command-in-readme", bool(m),
              f"found: {m.group(0)}" if m else f"no {kind} command discoverable in README")
    check("license", bool(meta.get("license")),
          (meta.get("license") or {}).get("spdx_id", "no license detected"))
    ci = [p for p in paths if p.startswith(".github/workflows/")]
    check("ci", bool(ci), ci[0] if ci else "no .github/workflows/*")
    examples = [p for p in paths if re.search(r"(^|/)(examples?|samples?|demo)/", p)]
    check("examples", bool(examples), examples[0] if examples else "no examples/ directory")
    tests = [p for p in paths if re.search(r"(^|/)(tests?|spec)/|_test\.|\.test\.", p)]
    check("tests-in-tree", bool(tests), tests[0] if tests else "no test files found")
    check("description", bool(meta.get("description")),
          meta.get("description") or "no repo description")
    agent_files = [p for p in paths
                   if p in ("AGENTS.md", "llms.txt", "CLAUDE.md", ".cursorrules")]
    check("agent-instructions", bool(agent_files),
          agent_files[0] if agent_files
          else "no AGENTS.md / llms.txt / CLAUDE.md at repo root")

    contributing = [p for p in paths if p in
                    ("CONTRIBUTING.md", ".github/CONTRIBUTING.md", "docs/CONTRIBUTING.md")]
    check("contributing", bool(contributing),
          contributing[0] if contributing else "no CONTRIBUTING.md")
    lockfiles = [p for p in paths if p.rsplit("/", 1)[-1] in LOCKFILES]
    check("lockfile", bool(lockfiles),
          lockfiles[0] if lockfiles else "no dependency lockfile committed")
    security = [p for p in paths if p in
                ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md")]
    check("security-policy", bool(security),
          security[0] if security else "no SECURITY.md")
    issue_templates = [p for p in paths
                       if p.startswith(".github/ISSUE_TEMPLATE/")]
    check("issue-templates", bool(issue_templates),
          issue_templates[0] if issue_templates
          else "no .github/ISSUE_TEMPLATE/*")
    # Archived = read-only on GitHub: an agent can audit and patch
    # forever and never land a PR. Flag it before any other work.
    check("not-archived", not meta.get("archived"),
          "archived (read-only)" if meta.get("archived") else "not archived")
    topics = meta.get("topics") or []
    check("topics", bool(topics),
          ", ".join(topics[:8]) if topics else "no GitHub topics set")
    pr_templates = [p for p in paths if p.lower() in
                    (".github/pull_request_template.md",
                     "pull_request_template.md",
                     "docs/pull_request_template.md")
                    or p.startswith(".github/PULL_REQUEST_TEMPLATE/")]
    check("pr-template", bool(pr_templates),
          pr_templates[0] if pr_templates
          else "no pull request template")
    env_files = [p for p in paths if p in
                 ("Dockerfile", "docker-compose.yml", "docker-compose.yaml",
                  "compose.yml", "compose.yaml")
                 or p.startswith(".devcontainer/")
                 or p.rsplit("/",1)[-1].startswith("Dockerfile.")]
    check("reproducible-env", bool(env_files),
          env_files[0] if env_files
          else "no Dockerfile / .devcontainer / compose file")
    # Who must review an agent's PR, and whether dependency updates
    # arrive as PRs: both decide if agent work lands or stalls.
    codeowners = [p for p in paths if p in
                  (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")]
    check("codeowners", bool(codeowners),
          codeowners[0] if codeowners else "no CODEOWNERS file")
    dep_updates = [p for p in paths if p in
                   (".github/dependabot.yml", ".github/dependabot.yaml",
                    "renovate.json", ".renovaterc.json",
                    ".github/renovate.json")]
    check("dependency-updates", bool(dep_updates),
          dep_updates[0] if dep_updates
          else "no Dependabot / Renovate config")
    # A committed real .env leaks secrets to every clone and agent
    # session; .env.example/.sample/.template are the safe pattern.
    committed_env = [p for p in paths
                     if re.fullmatch(r"\.env(\.[A-Za-z0-9_-]+)?",
                                     p.rsplit("/", 1)[-1])
                     and not p.rsplit("/", 1)[-1].endswith(
                         (".example", ".sample", ".template"))]
    check("no-committed-env", not committed_env,
          ("committed: " + ", ".join(committed_env[:3])) if committed_env
          else "no real .env file committed")
    # Without .gitignore an agent's first `git add .` can commit .env,
    # caches and build output; the ignore file is the guardrail that
    # makes the no-committed-env check stay true over time.
    gitignore = [p for p in paths if p == ".gitignore"]
    check("gitignore", bool(gitignore),
          gitignore[0] if gitignore else "no .gitignore at repo root")
    # Private keys / credential bundles committed to the tree are a
    # blocking leak for every clone and agent session, even when no
    # .env exists. Public keys (.pub) and examples are the safe pattern.
    key_files = [p for p in paths
                 if re.search(r"(?i)(^|/)(id_rsa|id_ed25519|id_ecdsa|id_dsa)$", p)
                 or re.search(r"(?i)\.(pem|key|p12|pfx|keystore|jks)$", p)
                 or re.search(r"(?i)(^|/)(credentials|service-account[^/]*)\.json$", p)]
    check("no-committed-private-keys", not key_files,
          ("committed: " + ", ".join(key_files[:3])) if key_files
          else "no private key / credential file committed")
    # Local hooks catch formatting/lint/secret slips before the commit;
    # without them an agent only learns from CI, one round-trip later.
    hooks = [p for p in paths if p in
             (".pre-commit-config.yaml", ".pre-commit-config.yml")
             or p.startswith(".husky/")]
    check("pre-commit-hooks", bool(hooks),
          hooks[0] if hooks else "no .pre-commit-config.yaml / .husky/*")
    # An unpinned runtime means the agent builds on whatever version is
    # installed and only learns from a red CI that it guessed wrong.
    # A Dockerfile/devcontainer already pins it, so either passes.
    runtime_pins = [p for p in paths if p in
                    (".nvmrc", ".node-version", ".python-version",
                     ".ruby-version", ".tool-versions", "mise.toml",
                     ".mise.toml", "rust-toolchain.toml",
                     "rust-toolchain", ".sdkmanrc", "global.json")]
    check("runtime-version-pinned", bool(runtime_pins or env_files),
          (runtime_pins[0] if runtime_pins else
           f"pinned by {env_files[0]}" if env_files else
           "no runtime version pin (.nvmrc / .python-version / .tool-versions / mise.toml / rust-toolchain.toml) and no Dockerfile/devcontainer"))

    score = sum(1 for f in findings if f["pass"])
    gaps = [f["check"] for f in findings if not f["pass"]]
    remediation, agents_md = remediate(
        owner, repo, meta, findings, gaps, ci, examples, tests,
        extra=(("Contributing", contributing), ("Lockfile", lockfiles),
               ("Security policy", security),
               ("Issue templates", issue_templates),
               ("PR template", pr_templates),
               ("Reproducible env", env_files),
               ("Code owners", codeowners),
               ("Dependency updates", dep_updates)))
    blocking = [x["gap"] for x in remediation if x["severity"] == "blocking"]
    verdict = ("blocked: fix " + ", ".join(blocking) + " first"
               if blocking else
               "agent-ready" if score == len(findings) else
               "usable: no blocking gaps, polish remains")
    receipt = {
        "ok": True,
        "verdict": verdict,
        "repo": f"{owner}/{repo}",
        "via": via,
        "default_branch": branch,
        "files_seen": len(paths),
        "tree_truncated": tree_truncated,
        "score": f"{score}/{len(findings)}",
        "findings": findings,
        "gaps": gaps,
        "remediation": remediation,
        "agents_md_draft": agents_md,
    }
    canonical = json.dumps(receipt, sort_keys=True, separators=(",", ":"))
    receipt["receipt_sha256"] = hashlib.sha256(canonical.encode()).hexdigest()
    return receipt



def receipt_markdown(r):
    """Human-readable receipt; same facts as the JSON, no new claims."""
    if not r.get("ok"):
        return f"# Repo Guardian\n\nAudit failed: {r.get('error', 'unknown')}\n"
    lines = [f"# Repo Guardian — {r['repo']}", "",
             f"Verdict: **{r.get('verdict','')}**", "",
             f"Score: **{r['score']}** agent-ready checks "
             f"(via {r['via']}, {r['files_seen']} files seen"
             + (", tree truncated by GitHub" if r["tree_truncated"] else "")
             + ")", "", "| Check | Pass | Evidence |", "|---|---|---|"]
    for f in r["findings"]:
        ev = str(f["evidence"]).replace("|", "\\|")
        lines.append(f"| {f['check']} | {'yes' if f['pass'] else 'no'} | {ev} |")
    if r["remediation"]:
        lines += ["", "## Fixes", ""]
        lines += [f"- [{x.get('severity','important')}] **{x['gap']}**: {x['fix']}"
                  for x in r["remediation"]]
    lines += ["", f"Receipt SHA-256: `{r['receipt_sha256']}`", ""]
    return "\n".join(lines)


def badge_svg(r):
    """Embeddable score badge; red/amber/green by fraction, honest on error."""
    if r.get("ok"):
        got, total = (int(x) for x in r["score"].split("/"))
        label = f"agent-ready {got}/{total}"
        frac = got / total if total else 0
        color = "#2ea44f" if frac >= 0.8 else "#d29922" if frac >= 0.5 else "#cf222e"
    else:
        label, color = "agent-ready unknown", "#6e7781"
    w = 110 + len(label) * 6
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="20">'
            f'<rect width="{w}" height="20" rx="3" fill="#24292f"/>'
            f'<rect x="82" width="{w-82}" height="20" rx="3" fill="{color}"/>'
            f'<text x="6" y="14" fill="#fff" font-family="Verdana" font-size="11">guardian</text>'
            f'<text x="88" y="14" fill="#fff" font-family="Verdana" font-size="11">{label}</text></svg>')


PAGE = """<!doctype html><title>Repo Guardian</title>
<h1>Repo Guardian</h1>
<p>Is this repo ready for an AI agent to work in? Audited from a Sprite,
through the Sprites GitHub connector. Receipt is hash-verifiable.</p>
<form action="/audit"><input name="repo" placeholder="owner/repo" size="40">
<button>Audit</button></form>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/health":
            self._send(200, json.dumps({"ok": True, "service": "repo-guardian",
                                         "connector": bool(os.environ.get("GITHUB_CONNECTION_ID"))}),
                       "application/json")
        elif u.path == "/audit":
            repo = (parse_qs(u.query).get("repo") or [""])[0].strip()
            if repo.count("/") != 1:
                body, code = json.dumps({"ok": False, "error": "use owner/repo"}), 400
            else:
                owner, name = repo.split("/", 1)
                result = audit(owner, name)
                if result.get("via") == "rejected":
                    self._send(400, json.dumps(result), "application/json")
                    return
                if (parse_qs(u.query).get("format") or [""])[0] == "md":
                    body, code = receipt_markdown(result), (200 if result["ok"] else 502)
                    self._send(code, body, "text/markdown; charset=utf-8")
                    return
                body, code = json.dumps(result, indent=2), (200 if result["ok"] else 502)
            self._send(code, body, "application/json")
        elif u.path == "/badge":
            repo = (parse_qs(u.query).get("repo") or [""])[0].strip()
            if repo.count("/") != 1:
                self._send(400, badge_svg({"ok": False}), "image/svg+xml")
            else:
                owner, name = repo.split("/", 1)
                self._send(200, badge_svg(audit(owner, name)), "image/svg+xml")
        else:
            self._send(200, PAGE, "text/html")

    def _send(self, code, body, ctype):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


def gate_exit(result, min_score=None):
    """CI gate: 1 audit failed, 2 blocked or below --min-score, else 0.
    min_score is a percentage (0-100) of checks that must pass, so a
    team can ratchet agent-readiness up without demanding perfection
    on day one. Blocked always fails, whatever the percentage says."""
    if not result.get("ok"):
        return 1
    if result["verdict"].startswith("blocked:"):
        return 2
    if min_score is not None:
        got, total = (int(x) for x in result["score"].split("/"))
        if total == 0 or got * 100 < min_score * total:
            return 2
    return 0


def main(argv=None, fetcher=fetch, out=print):
    """CLI: `guardian.py owner/repo [--md|--badge] [--min-score PCT]`
    audits once and exits 0 (usable/agent-ready and at/above the
    optional score gate), 2 (blocked or below the gate) or 1 (audit
    failed / bad usage), so a judge or CI job can gate on it without
    running the server. No argument starts the Sprite HTTP service."""
    import sys
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        port = int(os.environ.get("PORT", "8080"))
        out(f"Repo Guardian on :{port} (connector: "
            f"{'yes' if os.environ.get('GITHUB_CONNECTION_ID') else 'fallback'})")
        HTTPServer(("0.0.0.0", port), Handler).serve_forever()
        return 0
    repo, rest = argv[0], argv[1:]
    flags, min_score, i = set(), None, 0
    while i < len(rest):
        if rest[i] in ("--md", "--badge"):
            flags.add(rest[i]); i += 1
        elif rest[i] == "--min-score" and i + 1 < len(rest):
            try:
                min_score = int(rest[i + 1])
            except ValueError:
                min_score = -1
            i += 2
        else:
            flags.add(rest[i]); i += 1  # unknown -> usage error below
    if (repo.count("/") != 1 or flags - {"--md", "--badge"}
            or (min_score is not None and not 0 <= min_score <= 100)):
        out("usage: guardian.py [owner/repo [--md|--badge] [--min-score 0-100]]")
        return 1
    owner, name = repo.split("/", 1)
    result = audit(owner, name, fetcher=fetcher)
    if "--badge" in flags:
        out(badge_svg(result))
    elif "--md" in flags:
        out(receipt_markdown(result))
    else:
        out(json.dumps(result, indent=2))
    return gate_exit(result, min_score)


if __name__ == "__main__":
    raise SystemExit(main())
