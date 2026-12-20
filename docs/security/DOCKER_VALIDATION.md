# Docker sandbox validation

After the Docker restart on 20 December 2026, client and server 29.10.2 responded
successfully. The local Python 3.14.2 suite passed 269 tests, including new scope,
container cleanup and bounded-output-capture regressions. Bandit medium/high checks,
project boundaries, license checks and whitespace checks passed.

The digest-pinned Chainguard image passed five real-container checks:

1. A narrow public read mount exposes its input but not a private sibling; its input
   stays read-only, an explicitly writable output works, and the tool runs as UID 65532.
2. Empty filesystem scopes expose no host workspace data.
3. Invalid workspace paths are rejected without creating outside host directories.
4. A one-second execution timeout removes the sleeping tool container.
5. The allowlisted local HTTP target succeeds, a disallowed alias returns 403, and a
   connection made directly without the proxy cannot reach the fixture.

The checker cleans up only its own uniquely named containers and networks. Its write
fixture is below a private mode-0700 temporary parent. The leaf grants the configured
container UID access only for this disposable test; production directories and the
sandbox's read-only, no-capabilities, non-root and network controls are not relaxed.

Reproduce with:

```bash
uv run --no-sync python scripts/check_docker_sandbox.py validation/docker-integration.json
```

See [the machine-readable local result](docker-validation.json). GitHub CI runs the
same checker on Linux and uploads its report. The signing job depends on it passing.

These checks verify the tested paths, not a complete security audit or proof against
all filesystem races/network behaviors. Current output capture stores at most 5 MB per
stream on the host before applying the requested presentation limit. No paid provider
call was made: the current environment has no configured model-provider API key.
OIDC signing requires the trusted-main CI environment. Branch protection/required-check
settings remain a separate repository configuration step.
