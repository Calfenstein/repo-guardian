# Repo Guardian — Fly.io Hack-mas 2026

A personal agent that lives on a Sprite and answers one question:
**is this GitHub repo ready for an AI agent to work in?**

It audits the repo through the Sprites GitHub connector — the API key
stays off the Sprite, calls go through the gateway — and returns a
verifiable receipt: a plain verdict (blocked / usable / agent-ready), fixes graded blocking/important/polish so the first fix is the one that unblocks an agent, and twenty-five deterministic checks (README, build/test/lint
commands discoverable in the README, license, CI, examples, tests,
description, agent instructions file, contributing guide, dependency
lockfile, security policy, issue templates, not-archived — an archived
repo is read-only, so agent PRs can never merge — GitHub topics, pull request template, a reproducible environment file (Dockerfile/.devcontainer/compose), CODEOWNERS so agent PRs reach the right reviewers, and Dependabot/Renovate config so dependency updates arrive as reviewable PRs), each with evidence, the concrete
gaps, a remediation fix per gap, an `AGENTS.md` draft built only from
verified evidence (unknown commands stay TODO, never invented), and a
SHA-256 hash over inputs and findings so the receipt can be re-checked
later.

No model calls, no token in the Sprite or the repo, honest errors
(404 = repo not found, 403 = connector permission/rate limit; it never
fakes a pass).

## Run it on a Sprite

```bash
sprite-env connectors find github   # get the connection id
GITHUB_CONNECTION_ID=<id> PORT=8080 python3 guardian.py
# open the Sprite URL, enter owner/repo, get the receipt
```

One-shot CLI (no server, CI-gateable): `python3 guardian.py owner/repo`
prints the JSON receipt (`--md` for Markdown, `--badge` for the SVG)
and exits 0 usable/agent-ready, 2 blocked, 1 audit failed.
`--min-score 80` adds a ratchet: exit 2 when fewer than 80% of checks
pass, so a team can gate CI on agent-readiness and raise the bar as
gaps close (blocked always fails, whatever the percentage). A ready
workflow lives in `examples/github-action.yml`.

Endpoints: `/audit?repo=owner/repo` (JSON receipt),
`/audit?repo=owner/repo&format=md` (Markdown receipt for issues/PRs),
`/badge?repo=owner/repo` (embeddable SVG score badge), `/health`.

Without `GITHUB_CONNECTION_ID` it falls back to the public GitHub API
for local dev and labels the receipt `public-api-fallback` — on the
Sprite the connector path is the real one.

## Tests

```bash
python3 test_guardian.py   # 18 tests: scoring, stable hash, honest 404/403, markdown+badge,
# slug injection, connector README path, archived/topics, PR template/env,
# codeowners/dependency updates, severity/verdict, CLI exits, committed
# .env/private keys, .gitignore, pre-commit hooks, runtime version pin,
# --min-score CI gate
```

Built during Hack-mas (Dec 26, 2026 – Jan 1, 2027) with AI assistance,
as the rules allow. One file, stdlib only.
