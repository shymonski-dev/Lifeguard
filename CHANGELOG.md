# Changelog

## 1.2.0 — unreleased

- Apply runtime command policy checks to standard verification and gate LangGraph tool
  execution on all required verification results. Revalidate checkpoints on resume/replay
  and preserve successful tool results for unchanged specifications.
- Refresh optional Python dependency security floors and add a hash-bearing uv lockfile,
  weekly dependency maintenance and live advisory auditing. Require supported Python 3.11+.
- Validate Action inputs and pass literal arguments; install a separate locked environment.
- Pin CI Actions, build tools, bootstrap downloads and the shared container image.
- Fix the CI governance-file allowlist and package runtime resources in wheels/sdists.
- Document current OWASP LLM/agentic categories with partial mappings and explicit exclusions,
  retain historical matrix verification, and distinguish mapping coverage from certification.
- Add a reproducible pass/deny demonstration and isolated installed-wheel release verification.

Historical `v1.0`/`v1.1` GitHub tags predate these changes and used `0.1.0` package metadata.
They are retained as historical releases. This change does not create a new release tag.
