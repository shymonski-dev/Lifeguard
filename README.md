# Lifeguard

[![Lifeguard Workflow](https://github.com/shymonski-dev/Lifeguard/actions/workflows/lifeguard.yml/badge.svg)](https://github.com/shymonski-dev/Lifeguard/actions/workflows/lifeguard.yml)

Lifeguard checks declared AI-agent specifications against security policy and gates optional tool execution and releases. It produces evidence logs, runs deterministic command-policy tests, and can require a recorded human legislative-review decision. Passing verification is not security certification or proof of legal compliance.

**Core has no third party Python dependencies.** Some features rely on external tools such as Docker and Sigstore. Pure Python. Deny by default.

This branch prepares **1.2.0**. Published `v1.0` and `v1.1` tags are historical versions;
there is no `v1.2.0` release yet. Python 3.11 or newer is required. See the
[security update notes](docs/security/DEPENDENCIES.md) and [changelog](CHANGELOG.md).

## UK and EU reference workflow

Run the [offline legislative review example](examples/legislative/README.md) with OpenSSH.
It compares a synthetic notice with a retention schedule, checks dated sources,
and verifies a signed reviewer decision against the exact evidence. A changed
notice or source summary requires fresh approval.

```sh
python -m lifeguard.reference_review demo --case examples/legislative/case.json --output validation/notice-demo
```

## Suggested applications for specialist agents

Legislative Review Agent
Use case: checks contracts, policies, or guidance against current United Kingdom and European Union legal sources, flags conflicts, and creates an auditable decision pack for human approval.

Supplier Risk Review Agent
Use case: reviews supplier claims and documents, verifies trust and freshness of supporting evidence, applies security policy gates, and produces approve or reject recommendations with full traceability.

Tax and Administrative Readiness Agent
Use case: validates filings and supporting documents against current rules and internal controls, catches missing or weak evidence, and blocks release until required human decisions are recorded.



## Install

```bash
pip install -e .
# or, with optional LangGraph runtime support:
pip install -e ".[graph_runtime]"
```

For the reproducible development/demo environment, use [uv](https://docs.astral.sh/uv/)
0.14.0 and the checked-in lockfile. This preserves an existing `.venv`:

```bash
export UV_PROJECT_ENVIRONMENT=.venv-demo
uv sync --locked --all-extras --group dev --no-install-project --no-build
uv sync --locked --all-extras --group dev --no-build-isolation
uv run --no-sync python scripts/run_demo.py --output validation/my-demo
```

The output directory must be new. [Browse the checked-in demo](examples/demo/README.md)
to inspect passing and denied specifications, check results, evidence and a file manifest.
The demo executes no tool commands and needs no provider keys or Docker.

## Quick start

```bash
# Generate a local spec (no API key required)
python3 -m lifeguard init --path spec.json --profile secure_code_review_local

# Verify the agent specification
python3 -m lifeguard verify --spec spec.json --evidence evidence.jsonl

# View available profiles
python3 -m lifeguard profiles
```

See [`examples/`](examples/) for a worked example with expected output.

## GitHub Action

The reusable GitHub Action supports GitHub-hosted Linux and macOS x64/arm64 runners with Bash and
`python3`. Inputs are validated before installation and passed as literal arguments.
It installs packages into a separate locked environment. Self-hosted runners need glibc
on Linux and support for Node 24 Actions.
Pin the reviewed implementation commit rather than a mutable tag:

```yaml
name: lifeguard-verify
on:
  workflow_dispatch:
  pull_request:
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Run Lifeguard verification
        uses: shymonski-dev/Lifeguard@2ab477e02c310ad80aae9f41171ba58ba8701f5f
        with:
          spec_path: examples/spec_local.json
          evidence_path: .lifeguard/evidence.jsonl
```

When live intelligence is enabled in your specification, add one provider key as a repository secret and pass it through environment variables:

```yaml
      - name: Run Lifeguard verification
        uses: shymonski-dev/Lifeguard@2ab477e02c310ad80aae9f41171ba58ba8701f5f
        with:
          spec_path: spec.json
          evidence_path: .lifeguard/evidence.jsonl
        env:
          OPENROUTER_API_KEY: ${{ secrets.OPENROUTER_API_KEY }}
```

Version 1.2.0 will receive a release tag only after review and an explicit release decision.
The commit pins above work independently of that future tag.

## What Lifeguard does

1. Loads an agent specification from JSON.
2. Compiles a concrete policy from that specification.
3. Applies the same runtime policy middleware checks to each declared tool command in both verification modes.
4. Applies threat checks based on risk level.
5. Runs a verification pipeline before release, including optional live intelligence freshness checks.
6. Optionally runs a legislative review gate (United Kingdom and European Union) requiring a human decision record.
7. Writes append-only evidence records with a SHA-256 hash chain.
8. Runs deterministic adversarial validation packs and scores resilience by risk level.
9. Supports optional deterministic LangGraph runtime execution with checkpoint, resume, and replay.

Standard verification checks the specification without executing tools. The LangGraph runtime
executes tools only after all required verification checks pass, with human approval required
for network access or file writes. Resume and replay rerun current safety checks. Successful
tool results are reused when the specification is unchanged; pending or failed tools still
require approval for network access or file writes.

## Project layout

| File | Purpose |
|------|---------|
| `src/lifeguard/spec_schema.py` | Specification model and validation |
| `src/lifeguard/policy_compiler.py` | Policy generation and command checks |
| `src/lifeguard/threat_model.py` | Risk templates and policy checks |
| `src/lifeguard/verification_pipeline.py` | Ordered verification steps |
| `src/lifeguard/evidence_store.py` | Tamper-evident evidence log |
| `src/lifeguard/live_intelligence.py` | Provider-backed live web intelligence with citations |
| `src/lifeguard/legislative_review.py` | Legislative review pack and decision file validation |
| `src/lifeguard/langgraph_runtime.py` | Deterministic LangGraph adapter runtime |
| `src/lifeguard/release_workflow.py` | Release packaging with signature |
| `src/lifeguard/docker_sandbox.py` | Hardened container sandbox execution |
| `src/lifeguard/cli.py` | Command line entry point |

## CLI commands

```bash
# Specification
python3 -m lifeguard init --path spec.json --profile secure_code_review
python3 -m lifeguard profiles
python3 -m lifeguard trust-source-profiles
python3 -m lifeguard quality --spec spec.json

# Verification
python3 -m lifeguard verify --spec spec.json --evidence evidence.jsonl
python3 -m lifeguard verify --spec spec.json --evidence evidence.jsonl --runtime langgraph --checkpoint-dir checkpoints

# Adversarial reporting
python3 -m lifeguard adversarial-report --evidence evidence.jsonl --limit 10

# Live intelligence (requires API key)
python3 -m lifeguard intelligence --spec spec.json

# Legislative review (requires API key)
python3 -m lifeguard legislative-review --spec spec.json --evidence evidence.jsonl

# Checkpoint resume and replay
python3 -m lifeguard resume --checkpoint checkpoints/<file>.json --evidence evidence_resume.jsonl --checkpoint-dir checkpoints_resume
python3 -m lifeguard replay --checkpoint checkpoints/<file>.json --evidence evidence_replay.jsonl --checkpoint-dir checkpoints_replay

# Compatibility adapters
python3 -m lifeguard compat-export --spec spec.json --adapter langchain --output export.json
python3 -m lifeguard compat-import --adapter langchain --input export.json --output imported.json

# Release
python3 -m lifeguard release --spec spec.json --evidence evidence.jsonl --output release_artifacts --signing-key-file signing.key

# Dashboard
python3 -m lifeguard dashboard --validation-root validation --output dashboard.html
```

## API keys

Live intelligence and legislative review require one provider key:

| Provider | Variable |
|----------|----------|
| OpenRouter | `OPENROUTER_API_KEY` |
| OpenAI | `OPENAI_API_KEY` |
| Anthropic | `ANTHROPIC_API_KEY` |

New profiles use GPT-6.3 Astra for live intelligence and legislative review.
OpenRouter uses `openai/gpt-6.3-astra` with the web plugin and requires
[account access to Astra](https://openrouter.ai/openai/gpt-6.3-astra).
For [direct OpenAI access](https://developers.openai.com/api/docs/models/gpt-6.3-astra),
set `provider` to `openai` and `model` to `gpt-6.3-astra` in each applicable
section (`live_data` or `legislative_review`). Both providers select the matching
Astra ID when the model field is omitted. Existing explicit model IDs take priority.

Astra requests use low reasoning effort by default and allow up to 4,096 output
tokens per request, including reasoning. Citation retries stay on Astra unless
`LIFEGUARD_LIVE_DATA_FALLBACK_MODEL` specifies another model.
The local smoke profile (`secure_code_review_local`) runs without any API key.

## Adversarial validation

Lifeguard mutates declared command strings with deterministic test cases for command
smuggling, external targets and related policy violations. The pass rate measures those
command-policy checks; it is not a benchmark of a model's prompt-injection resistance.

Pass rate thresholds by risk level:

| Risk | Verification | Release |
|------|-------------|---------|
| low | 0.70 | 0.80 |
| medium | 0.85 | 0.90 |
| high | 0.95 | 1.00 |

## Live intelligence

When `live_data.enabled=true`, verification enforces fresh, cited intelligence from trusted sources.

- Configurable trust tiers (high-trust and medium-trust domains)
- Corroboration across independent trusted domains
- Freshness windows per source type (news, official docs, security advisories)
- Managed trust source profiles with `python3 -m lifeguard trust-source-profiles`

## Legislative review

Optional legislative review gate for United Kingdom and European Union use cases.

1. Enable `legislative_review.enabled=true` in the specification.
2. Run `python3 -m lifeguard legislative-review --spec spec.json --evidence evidence.jsonl`.
3. Follow [governance operations](docs/GOVERNANCE.md) to review the frozen sources, sign and register the decision.
4. A separate operator countersigns for release. Missing, expired or withdrawn approval blocks release.

## Docker sandbox

Tool execution and the outbound gateway share the digest-pinned Chainguard Python image
in [`src/lifeguard/Dockerfile`](src/lifeguard/Dockerfile), with:

- `--cap-drop=ALL`, `--read-only`, `--no-new-privileges`
- Non-root user (65532:65532), PID and memory limits
- Network isolation with dedicated outbound gateway enforcing allowed hosts
- Host network mode blocked by policy
- Only declared host read/write scopes are mounted; escaping paths and symlinks are rejected
- Timed-out tool containers are forcibly removed and host-side output capture is bounded

Run real-container validation with:

```bash
uv run --no-sync python scripts/check_docker_sandbox.py validation/docker-integration.json
```

The check uses disposable local fixtures, not live providers. Host write directories must
be writable by the configured non-root container UID; the checker grants access only to
its private temporary fixture. See [container validation](docs/security/DOCKER_VALIDATION.md).

Unhardened images require a two-part explicit override:

```bash
LIFEGUARD_ALLOW_UNHARDENED_IMAGE=1
LIFEGUARD_ALLOW_UNHARDENED_IMAGE_ACK=I_UNDERSTAND_UNHARDENED_IMAGE_RISK
```

## Release controls

- High-risk releases require `--approved-by` and `--approval-id`
- Signing modes: `hmac` (default), `sigstore` (CI environments), `auto` (try Sigstore first)
- Compatibility gate validates adapter round trips before packaging
- OWASP matrix gate requires a documented disposition for all 20 current categories;
  the badge reports 15 partial mappings and five scope exclusions. This is not
  certification or measured security effectiveness. See [mapping scope](docs/compliance/README.md).

## Compatibility adapters

Export and import agent specifications to and from:

- **LangChain**: tool bundles with policy hints
- **LangGraph**: flow definitions with tool nodes
- **Model Context Protocol**: server bundles with deny-by-default gating

MCP import gating is fail-closed: pinned server version, trust profile, and host allow list are required. Local startup commands are blocked.

## Open source guardrails

Lifeguard blocks LangSmith service configuration in open source mode (`LANGSMITH_API_KEY`, `LANGCHAIN_TRACING_V2`, etc.).

## Design principles

- **Deterministic by default.** No evolutionary or mutation-driven agent design.
- **Deny by default.** Nothing executes unless explicitly permitted.
- **Human decision required** for tool execution that accesses the network or writes files.
- **Legislative review is decision support**, not automated legal advice.
- **Military and healthcare scopes are blocked** by specification validation.

## Notes

- This project uses extracted modules from a parent codebase so core verification runs in minimal environments.
- The `extracts/` directory contains vendored utility modules (circuit breaker, retry, JSON parser, AST guard, etc.).
- Zero runtime dependencies. Optional dependencies for LangGraph runtime and development tooling.

## Documentation

- [Operations Runbook](docs/OPERATIONS_RUNBOOK.md)
- [Forward Development Plan](docs/FORWARD_DEVELOPMENT_PLAN.md)
- [Adapter Migration Policy](docs/ADAPTER_MIGRATION_POLICY.md)

## Licensing

Lifeguard is distributed under a **Hybrid License** model to balance open innovation with sustainable development.

### Community Edition
The source code is available under the [Business Source License 1.1](LICENSE).
- **Free for non-production use:** You are encouraged to copy, modify, and redistribute Lifeguard for development, testing, and educational purposes.
- **Automatic transition:** This version will automatically convert to the **Apache License, Version 2.0** on February 21, 2029.

### Commercial Edition
Production use, commercial hosting, or bundling Lifeguard into a paid product or service requires a [Commercial License](COMMERCIAL-LICENSE.md).

Benefits of a Commercial License include:
- Right to use Lifeguard in production environments.
- Commercial support and priority bug fixes.
- Custom trust profiles and legislative review modules.

To request a commercial license, please contact [licensing@lifeguard.dev](mailto:licensing@lifeguard.dev) or open a [Commercial License Request](https://github.com/shymonski-dev/Lifeguard/issues/new?title=Commercial+License+Request).
