# Dependency and release supply chain

Reviewed on 2026-12-19. The core has no third-party Python runtime dependencies.
Optional LangGraph support, build tools and development tools are resolved in `uv.lock`,
including artifact hashes and environment markers. `pyproject.toml` also records security
floors so an ordinary optional installation cannot select the previously reviewed vulnerable versions.

Python 3.11 is the minimum supported version. Python 3.10 reached end of life on
2026-10-01; see the [Python version lifecycle](https://devguide.python.org/versions/).
CI covers Python 3.11, 3.14 and 3.15 with the optional runtime installed.

The isolated Python 3.14 environment's 84 third-party/build/tool packages were checked
with pip-audit 2.10.1 against the PyPI advisory API: **no known vulnerabilities found**.
The [recorded result](dependency-audit.json) is a dated snapshot. The live scheduled CI
audit can fail when new advisories appear. Neither advisory matching nor a lockfile
establishes absence of malicious packages, vulnerabilities or compromised publishers.

Reviewed upstream references include the [LangChain core deserialization advisory](https://github.com/langchain-ai/langchain/security/advisories/GHSA-pjwx-r37v-7724),
[LangGraph checkpoint hardening](https://github.com/langchain-ai/langgraph/security/advisories/GHSA-p437-qqcj-92cc),
and [urllib3 2.8.1 security fixes](https://github.com/urllib3/urllib3/releases/tag/2.8.1).
The locked versions are newer than the advisory-specific first fixes. Inspect `uv.lock`
for the full transitive set rather than assuming only the direct dependencies matter.

## Reproduce checks

Use uv 0.14.0. Use a new environment to preserve any existing `.venv`:

```bash
export UV_PROJECT_ENVIRONMENT=.venv-review
uv sync --locked --all-extras --group dev --no-install-project --no-build
uv sync --locked --all-extras --group dev --no-build-isolation
uv run --no-sync pytest -q tests
uv run --no-sync pip-audit --skip-editable --strict
uv run --no-sync bandit -q -r src/lifeguard scripts -ll -ii -s B104
uv run --no-sync python scripts/check_open_source_licenses.py
uv run --no-sync python scripts/check_distribution.py --dist-dir /tmp/lifeguard-dist-review
```

For the CI audit, only the first sync is needed: it audits all resolved external
packages without installing the unpublished Lifeguard project. Build isolation is
disabled only after the locked build tools have been installed. Downloads of external
packages are wheel-only during this bootstrap; the subsequent local project build uses
the pinned build backend. Plain `pip install` remains supported, but the exact environment
is reproducible only when using the lockfile.

## Pins and updates

- GitHub Actions use full upstream commit IDs. Workflow checkout does not persist credentials.
- uv 0.14.0 archives have explicit SHA-256 pins in the composite Actions, verified against
  the [official release assets](https://github.com/astral-sh/uv/releases/tag/0.14.0).
- Gitleaks 8.30.1 is downloaded with a pinned release-asset checksum. It does not execute
  the commercial Gitleaks Action or depend on a moving `latest` binary.
- Actionlint 1.7.12 is also downloaded with a pinned release-asset checksum for workflow validation.
- The shared tool/gateway image comes from the packaged `src/lifeguard/Dockerfile`.
  Its digest was resolved from the Chainguard registry manifest for Linux amd64/arm64.
  Environment overrides remain operator-controlled and should also use reviewed digests.
- Dependabot opens weekly updates for uv packages, Action commits and the Docker digest.
  There is no auto-merge. uv/Gitleaks bootstrap version/checksum changes require a reviewed
  update of their explicit pins as well as testing; the same applies to actionlint.
  Do not copy an unverified hash from a PR.

After changing Python requirements, run `uv lock --upgrade`, review the version/hash diff,
repeat the audit and tests, and update the dated audit record. Security fixes may require
raising optional transitive dependency floors as well as updating the lockfile.

## CI and trust boundaries

Pull-request jobs have read-only repository permissions and no OIDC signing permission.
There are no `pull_request_target` or `workflow_run` execution triggers. Only a successful
push/dispatch on `main`, after the test/security/package/Action jobs pass, can exercise
the Sigstore signing job. It uploads the complete release directory and compliance pack.
Creating an actual GitHub release or tag remains an explicit maintainer action.

Configure required status checks and branch protection/rulesets in repository settings
before treating CI as a mandatory merge gate. A workflow file alone cannot enforce that
repository setting. Dependabot and scheduled jobs take effect once this change reaches
the default branch; the draft PR itself does not activate them.

The local demonstration exercises specification verification and expected denial without
running commands or provider requests. Native LangGraph tests use controlled fake tools.
Docker network behavior and live provider freshness require separate integration checks;
passing unit/static checks is not a claim that those external systems were audited.
