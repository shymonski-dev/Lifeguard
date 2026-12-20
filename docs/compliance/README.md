# OWASP mappings

The current matrix is packaged with Lifeguard at
[`src/lifeguard/data/owasp_control_matrix.json`](../../src/lifeguard/data/owasp_control_matrix.json).
It uses the OWASP LLM 2026 and Agentic Applications 2026 category identifiers.
Each entry records its implementation references, tests, rationale and limitations.

The release gate checks that every category has a documented disposition. A partial
mapping counts toward mapping coverage; an explicitly excluded category does not.
The badge reports category mappings, not security effectiveness, OWASP endorsement,
certification or comprehensive protection. Read the limitations before relying on a mapping.

The historical matrix is retained in `legacy_control_matrix.json` for older compliance
packs. Those packs retain their original framework identifiers and meaning; they are
not relabeled as current coverage.
