# Local validation record

Validation date: 2026-12-19. Version prepared: 1.2.0 (unreleased).

| Check | Observed result |
| --- | --- |
| Full suite, CPython 3.11.15 | 259 passed; locked optional runtime installed |
| Full suite, CPython 3.14.2 | 259 passed; locked optional runtime installed |
| Full suite, CPython 3.15.3 | 259 passed; locked optional runtime installed |
| Native LangGraph allowed/denied paths | Passed with controlled fake tool executors |
| Current dependency audit | 84 external packages, zero known advisories reported |
| Bandit medium/high checks | Passed for `src/lifeguard` and `scripts`; B104 excluded for the intentional container-gateway listener |
| Actionlint 1.7.12 | Workflow syntax and expressions passed |
| Gitleaks 8.30.1 | Implementation history scanned with redaction enabled; no leaks found |
| Action input/argument tests | Literal quotes/shell-looking text preserved; invalid inputs rejected |
| Real Action installer and verifier | Installed separate locked core environment; allowed case exited 0, denied case exited 1; output flags matched |
| Wheel and sdist resources | Current control matrix, trust profiles and image pin included |
| Installed wheel outside checkout | Core verification, key-based release and eight-file compliance-pack verification passed in a new environment with no runtime dependencies |
| Demonstration | Passing and denied examples, evidence and file manifest generated without tools/provider calls |

The binaries used for uv, Gitleaks and actionlint were checked against official release
asset digests before use. The sandbox image manifest digest was resolved and checked from
the Chainguard registry and includes Linux amd64 and arm64 platforms.

## Post-reboot container validation

The initial Docker availability blocker was resolved on 2026-12-20 with client/server 29.10.2.
The completed sandbox changes passed 269 local tests on Python 3.14.2 and the five
real-container checks recorded in [DOCKER_VALIDATION.md](DOCKER_VALIDATION.md).
These checks use the default digest-pinned image and preserve normal container controls.
The PR workflow now repeats them on Linux before trusted-main signing can run.

No provider API key is configured in the current environment, so live model inference
has not been exercised and no provider spend was incurred. Hosted trusted-main CI is
still required to validate OIDC/Sigstore. Repository required-check protection is not yet
configured; the merge review checks status without bypassing any repository rules.

Known-advisory matching is not malware detection or a comprehensive security audit.
Review the OWASP scope exclusions and repository-settings requirements in
[DEPENDENCIES.md](DEPENDENCIES.md) before using verification as a release gate.
