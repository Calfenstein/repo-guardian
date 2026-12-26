import base64

import guardian


def fake_fetcher_factory(meta_status=200):
    def fetcher(path):
        if path == "/repos/o/r":
            return meta_status, {
                "default_branch": "main",
                "description": "demo repo",
                "license": {"spdx_id": "MIT"},
            }, "test"
        if "/git/trees/" in path:
            return 200, {"tree": [
                {"path": "README.md", "type": "blob"},
                {"path": ".github/workflows/ci.yml", "type": "blob"},
                {"path": "examples/hello.py", "type": "blob"},
                {"path": "tests/test_x.py", "type": "blob"},
            ]}, "test"
        if path.endswith("/readme"):
            return 200, {}, "test"  # no download_url -> empty readme
        return 404, {}, "test"
    return fetcher


def test_audit_scores_and_hashes():
    r = guardian.audit("o", "r", fetcher=fake_fetcher_factory())
    assert r["ok"] and r["files_seen"] == 4
    assert "readme" in r["gaps"]  # empty README is a gap, not a fake pass
    assert len(r["receipt_sha256"]) == 64
    r2 = guardian.audit("o", "r", fetcher=fake_fetcher_factory())
    assert r["receipt_sha256"] == r2["receipt_sha256"]  # stable hash


def test_not_found_and_forbidden_are_honest():
    assert guardian.audit("o", "r", fetcher=fake_fetcher_factory(404))["error"] == "repo not found"
    assert "403" in guardian.audit("o", "r", fetcher=fake_fetcher_factory(403))["error"]


def test_contributing_lockfile_and_truncation():
    r = guardian.audit("o", "r", fetcher=fake_fetcher_factory())
    assert "contributing" in r["gaps"] and "lockfile" in r["gaps"]
    assert r["tree_truncated"] is False
    assert r["score"].endswith("/25")
    assert "Contributing: none found" in r["agents_md_draft"]


def test_remediation_and_agents_draft_use_only_evidence():
    r = guardian.audit("o", "r", fetcher=fake_fetcher_factory())
    assert "agent-instructions" in r["gaps"]  # no AGENTS.md in fake tree
    fixes = {x["gap"]: x["fix"] for x in r["remediation"]}
    assert set(fixes) == set(r["gaps"])  # every gap has a concrete fix
    draft = r["agents_md_draft"]
    assert "demo repo" in draft and ".github/workflows/ci.yml" in draft
    # README was empty, so no command may be invented in the draft
    assert draft.count("TODO — not discoverable") == 3


def test_security_issue_templates_markdown_badge():
    r = guardian.audit("o", "r", fetcher=fake_fetcher_factory())
    assert r["score"].endswith("/25")
    assert "security-policy" in r["gaps"] and "issue-templates" in r["gaps"]
    md = guardian.receipt_markdown(r)
    assert r["receipt_sha256"] in md and "| security-policy | no |" in md
    assert "## Fixes" in md
    svg = guardian.badge_svg(r)
    assert svg.startswith("<svg") and r["score"] in svg
    assert "unknown" in guardian.badge_svg({"ok": False})
    assert "Audit failed" in guardian.receipt_markdown({"ok": False, "error": "x"})

def test_slug_validation_blocks_path_injection():
    calls = []
    def spy(path):
        calls.append(path)
        return 200, {}, "test"
    for owner, repo in [("../etc", "r"), ("o", "r/../../user"), ("o?x=1", "r"),
                        ("", "r"), ("o", ""), ("o o", "r"), ("..", "..")]:
        r = guardian.audit(owner, repo, fetcher=spy)
        assert r["ok"] is False and r["via"] == "rejected", (owner, repo)
    assert calls == []  # nothing reached the gateway
    assert guardian.valid_slug("fly-apps", "sprites.dev_1")


def test_readme_read_via_connector_base64_not_raw_url():
    body = "# Demo\n\nRun: pytest -q\nBuild: make build\nLint: ruff check .\n"
    def fetcher(path):
        if path == "/repos/o/r":
            return 200, {"default_branch": "main", "description": "d",
                         "license": {"spdx_id": "MIT"}}, "test"
        if "/git/trees/" in path:
            return 200, {"tree": [{"path": "README.md", "type": "blob"}]}, "test"
        if path.endswith("/readme"):
            return 200, {"encoding": "base64",
                         "content": base64.b64encode(body.encode()).decode(),
                         "download_url": "https://evil.example/never-fetched"}, "test"
        return 404, {}, "test"
    r = guardian.audit("o", "r", fetcher=fetcher)
    passed = {f["check"] for f in r["findings"] if f["pass"]}
    assert {"readme", "build-command-in-readme", "test-command-in-readme",
            "lint-command-in-readme"} <= passed
    assert "TODO — not discoverable" not in r["agents_md_draft"]


def test_archived_repo_and_topics():
    def fetcher(path):
        if path == "/repos/o/r":
            return 200, {"default_branch": "main", "description": "d",
                         "license": {"spdx_id": "MIT"}, "archived": True,
                         "topics": ["ai-agents", "mcp"]}, "test"
        if "/git/trees/" in path:
            return 200, {"tree": []}, "test"
        return 404, {}, "test"
    r = guardian.audit("o", "r", fetcher=fetcher)
    assert "not-archived" in r["gaps"]  # read-only repo flagged
    fixes = {x["gap"]: x["fix"] for x in r["remediation"]}
    assert "read-only" in fixes["not-archived"]
    passed = {f["check"]: f["evidence"] for f in r["findings"] if f["pass"]}
    assert passed["topics"] == "ai-agents, mcp"
    # default fake repo: not archived passes, no topics is a gap
    r2 = guardian.audit("o", "r", fetcher=fake_fetcher_factory())
    assert "not-archived" not in r2["gaps"] and "topics" in r2["gaps"]


def test_pr_template_and_reproducible_env():
    def fetcher(path):
        if path == "/repos/o/r":
            return 200, {"default_branch": "main", "description": "d",
                         "license": {"spdx_id": "MIT"}}, "test"
        if "/git/trees/" in path:
            return 200, {"tree": [
                {"path": ".github/pull_request_template.md", "type": "blob"},
                {"path": ".devcontainer/devcontainer.json", "type": "blob"},
            ]}, "test"
        return 404, {}, "test"
    r = guardian.audit("o", "r", fetcher=fetcher)
    passed = {f["check"]: f["evidence"] for f in r["findings"] if f["pass"]}
    assert passed["pr-template"].endswith("pull_request_template.md")
    assert passed["reproducible-env"].startswith(".devcontainer/")
    assert "PR template: `.github/pull_request_template.md`" in r["agents_md_draft"]
    r2 = guardian.audit("o", "r", fetcher=fake_fetcher_factory())
    assert "pr-template" in r2["gaps"] and "reproducible-env" in r2["gaps"]
    fixes = {x["gap"]: x["fix"] for x in r2["remediation"]}
    assert set(fixes) == set(r2["gaps"])



def test_codeowners_and_dependency_updates():
    def fetcher(path):
        if path == "/repos/o/r":
            return 200, {"default_branch": "main", "description": "d",
                         "license": {"spdx_id": "MIT"}}, "test"
        if "/git/trees/" in path:
            return 200, {"tree": [
                {"path": ".github/CODEOWNERS", "type": "blob"},
                {"path": ".github/dependabot.yml", "type": "blob"},
            ]}, "test"
        return 404, {}, "test"
    r = guardian.audit("o", "r", fetcher=fetcher)
    passed = {f["check"]: f["evidence"] for f in r["findings"] if f["pass"]}
    assert passed["codeowners"] == ".github/CODEOWNERS"
    assert passed["dependency-updates"] == ".github/dependabot.yml"
    assert "Code owners: `.github/CODEOWNERS`" in r["agents_md_draft"]
    r2 = guardian.audit("o", "r", fetcher=fake_fetcher_factory())
    assert "codeowners" in r2["gaps"] and "dependency-updates" in r2["gaps"]
    fixes = {x["gap"]: x["fix"] for x in r2["remediation"]}
    assert set(fixes) == set(r2["gaps"])


def test_severity_order_and_verdict():
    r = guardian.audit("o", "r", fetcher=fake_fetcher_factory())
    order = {"blocking": 0, "important": 1, "polish": 2}
    sevs = [order[x["severity"]] for x in r["remediation"]]
    assert sevs == sorted(sevs)  # blocking fixes first
    assert set(guardian.SEVERITY) == set(guardian.REMEDIATION)  # all 25 graded
    # fake repo: no README content / no test command = blocking
    assert r["verdict"].startswith("blocked:")
    assert "readme" in r["verdict"]
    md = guardian.receipt_markdown(r)
    assert "Verdict:" in md and "[blocking]" in md
    # archived repo is the first fix an agent must see
    def fetcher(path):
        if path == "/repos/o/r":
            return 200, {"default_branch": "main", "archived": True}, "test"
        if "/git/trees/" in path:
            return 200, {"tree": []}, "test"
        return 404, {}, "test"
    r2 = guardian.audit("o", "r", fetcher=fetcher)
    assert r2["remediation"][0]["severity"] == "blocking"
    assert "not-archived" in r2["verdict"]

def test_cli_exit_codes_and_formats():
    out = []
    # fake repo is blocked (no README content) -> exit 2, JSON by default
    assert guardian.main(["o/r"], fetcher=fake_fetcher_factory(),
                         out=out.append) == 2
    assert '"verdict": "blocked:' in out[-1]
    assert guardian.main(["o/r", "--md"], fetcher=fake_fetcher_factory(),
                         out=out.append) == 2
    assert out[-1].startswith("# Repo Guardian")
    assert guardian.main(["o/r", "--badge"], fetcher=fake_fetcher_factory(),
                         out=out.append) == 2
    assert out[-1].startswith("<svg")
    # bad usage and failed audit exit 1, never a fake success
    assert guardian.main(["no-slash"], out=out.append) == 1
    assert guardian.main(["o/r", "--nope"], out=out.append) == 1
    assert guardian.main(["o/r"], fetcher=fake_fetcher_factory(404),
                         out=out.append) == 1
    # --min-score gate: bad values are usage errors, never a pass
    assert guardian.main(["o/r", "--min-score", "101"], out=out.append) == 1
    assert guardian.main(["o/r", "--min-score", "x"], out=out.append) == 1
    assert guardian.main(["o/r", "--min-score"], out=out.append) == 1

def test_min_score_gate():
    usable = {"ok": True, "verdict": "usable: no blocking gaps, polish remains",
              "score": "20/25"}  # 80%
    assert guardian.gate_exit(usable) == 0
    assert guardian.gate_exit(usable, 80) == 0   # at the gate passes
    assert guardian.gate_exit(usable, 81) == 2   # below the gate fails CI
    assert guardian.gate_exit(usable, 0) == 0
    blocked = {"ok": True, "verdict": "blocked: fix readme first",
               "score": "24/25"}
    assert guardian.gate_exit(blocked, 0) == 2   # blocked beats percentage
    assert guardian.gate_exit({"ok": False, "error": "x"}, 0) == 1

def test_committed_env_blocks_but_example_passes():
    def make(paths):
        def fetcher(path):
            if path == "/repos/o/r":
                return 200, {"default_branch": "main", "description": "d",
                             "license": {"spdx_id": "MIT"}}, "test"
            if "/git/trees/" in path:
                return 200, {"tree": [{"path": p, "type": "blob"} for p in paths]}, "test"
            return 200, {}, "test"
        return fetcher
    bad = guardian.audit("o", "r", fetcher=make(["README.md", ".env", "app/.env.local"]))
    assert "no-committed-env" in bad["gaps"]
    assert bad["verdict"].startswith("blocked:")
    assert any(x["gap"] == "no-committed-env" and x["severity"] == "blocking"
               for x in bad["remediation"])
    good = guardian.audit("o", "r", fetcher=make(["README.md", ".env.example"]))
    assert "no-committed-env" not in good["gaps"]


def test_gitignore_guardrail():
    def make(paths):
        def fetcher(path):
            if path == "/repos/o/r":
                return 200, {"default_branch": "main", "description": "d",
                             "license": {"spdx_id": "MIT"}}, "test"
            if "/git/trees/" in path:
                return 200, {"tree": [{"path": p, "type": "blob"} for p in paths]}, "test"
            return 200, {}, "test"
        return fetcher
    assert "gitignore" in guardian.audit("o","r",fetcher=make(["README.md"]))["gaps"]
    ok = guardian.audit("o","r",fetcher=make(["README.md", ".gitignore"]))
    assert "gitignore" not in ok["gaps"]
    assert any(x["gap"]=="gitignore" and x["severity"]=="important"
               for x in guardian.audit("o","r",fetcher=make([]))["remediation"])


def test_committed_private_keys_block_but_public_passes():
    def make(paths):
        def fetcher(path):
            if path == "/repos/o/r":
                return 200, {"default_branch": "main", "description": "d",
                             "license": {"spdx_id": "MIT"}}, "test"
            if "/git/trees/" in path:
                return 200, {"tree": [{"path": p, "type": "blob"} for p in paths]}, "test"
            return 200, {}, "test"
        return fetcher
    bad = guardian.audit("o", "r", fetcher=make(["README.md", "deploy/id_rsa", "certs/prod.pem", "credentials.json"]))
    assert "no-committed-private-keys" in bad["gaps"]
    assert bad["verdict"].startswith("blocked:")
    assert any(x["gap"] == "no-committed-private-keys" and x["severity"] == "blocking"
               for x in bad["remediation"])
    good = guardian.audit("o", "r", fetcher=make(["README.md", "deploy/id_rsa.pub", ".env.example"]))
    assert "no-committed-private-keys" not in good["gaps"]


def test_pre_commit_hooks():
    def make(paths):
        def fetcher(path):
            if path == "/repos/o/r":
                return 200, {"default_branch": "main", "description": "d",
                             "license": {"spdx_id": "MIT"}}, "test"
            if "/git/trees/" in path:
                return 200, {"tree": [{"path": p, "type": "blob"} for p in paths]}, "test"
            return 200, {}, "test"
        return fetcher
    assert "pre-commit-hooks" in guardian.audit("o","r",fetcher=make(["README.md"]))["gaps"]
    for p in (".pre-commit-config.yaml", ".husky/pre-commit"):
        r = guardian.audit("o","r",fetcher=make(["README.md", p]))
        assert "pre-commit-hooks" not in r["gaps"], p
    assert any(x["gap"]=="pre-commit-hooks" and x["severity"]=="polish"
               for x in guardian.audit("o","r",fetcher=make([]))["remediation"])


def test_runtime_version_pinned():
    def make(paths):
        def fetcher(path):
            if path == "/repos/o/r":
                return 200, {"default_branch": "main", "description": "d",
                             "license": {"spdx_id": "MIT"}}, "test"
            if "/git/trees/" in path:
                return 200, {"tree": [{"path": p, "type": "blob"} for p in paths]}, "test"
            return 200, {}, "test"
        return fetcher
    assert "runtime-version-pinned" in guardian.audit("o","r",fetcher=make(["README.md"]))["gaps"]
    for p in (".nvmrc", ".python-version", ".tool-versions", "mise.toml",
              "rust-toolchain.toml", "Dockerfile"):
        r = guardian.audit("o","r",fetcher=make(["README.md", p]))
        assert "runtime-version-pinned" not in r["gaps"], p
    assert any(x["gap"]=="runtime-version-pinned" and x["severity"]=="important"
               for x in guardian.audit("o","r",fetcher=make([]))["remediation"])


if __name__ == "__main__":
    test_audit_scores_and_hashes()
    test_not_found_and_forbidden_are_honest()
    test_contributing_lockfile_and_truncation()
    test_remediation_and_agents_draft_use_only_evidence()
    test_security_issue_templates_markdown_badge()
    test_slug_validation_blocks_path_injection()
    test_readme_read_via_connector_base64_not_raw_url()
    test_archived_repo_and_topics()
    test_pr_template_and_reproducible_env()
    test_codeowners_and_dependency_updates()
    test_severity_order_and_verdict()
    test_cli_exit_codes_and_formats()
    test_committed_env_blocks_but_example_passes()
    test_gitignore_guardrail()
    test_committed_private_keys_block_but_public_passes()
    test_pre_commit_hooks()
    test_runtime_version_pinned()
    test_min_score_gate()
    print("18 tests OK")




