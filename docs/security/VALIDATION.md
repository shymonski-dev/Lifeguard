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

Docker's server did not respond to a version probe, so no local real-container or egress
integration claim is made. No live provider request or GitHub OIDC signing operation was
performed locally. The trusted-main CI signing job remains the environment for testing
the complete Sigstore flow. Hosted CI results are linked from the pull request and are
separate from this local record.

Known-advisory matching is not malware detection or a comprehensive security audit.
Review the OWASP scope exclusions and repository-settings requirements in
[DEPENDENCIES.md](DEPENDENCIES.md) before using verification as a release gate.
