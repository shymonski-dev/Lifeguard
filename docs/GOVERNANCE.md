# Legislative governance operations

The same signed review rules apply to the UK/EU reference and live legislative cases with a required human decision. One registered decision is current per specification name. Assign unique, stable names to independent cases or give them separate registers. The synthetic example uses its own register.

## Provision trust once

The deployment owner keeps two OpenSSH allowed-signers files and a local SQLite register together outside the case or release directory. Each line contains one exact principal and one Ed25519 public key. Use distinct people with separate keys. Example filenames and contents follow.

```text
# /trusted/reviewers
alice namespaces="lifeguard-uk-eu-review-v1" ssh-ed25519 REVIEWER_PUBLIC_KEY_DATA

# /trusted/reviewers.operators
bob namespaces="lifeguard-release-v1" ssh-ed25519 OPERATOR_PUBLIC_KEY_DATA
```

```sh
export LIFEGUARD_REVIEWERS=/trusted/reviewers
export LIFEGUARD_AUDIT_LOG=/trusted/governance-events.jsonl
python -m lifeguard.reference_review init-register --allowed-signers /trusted/reviewers
```

This creates `/trusted/reviewers.sqlite3` once. Back up the register and trust files together. Only the designated registrar should be able to write decisions. Configure file permissions, trusted paths and process identity outside agent control. Losing the register blocks new releases. Restore it from backup before resuming. Distinct principal names and keys cannot establish that two accounts correspond to different humans. The deployment owner is responsible for enrolment, role assignments and removal.

## Collect and decide

Use [the reference guide](../examples/legislative/README.md) for the offline exercise. For a live case, enable legislative review, require the human decision, choose jurisdictions, specify a target date and configure the provider key separately. Missing target dates use the UTC assessment day. Use a new evidence directory for each refresh.

```sh
python -m lifeguard legislative-review --spec spec.json --evidence run1/events.jsonl
```

The first successful collection leaves release blocked until review. Inspect `run1/legislative_review_pack.json`. It includes the rules, model summaries, source URLs, UTC retrieval timestamps, content types, SHA-256 digests and original response bodies encoded as Base64. Keep archived material private. Retrieval accepts only approved public HTTPS hosts, HTML, plain text or PDF, with a 2 MB maximum per document and no redirects. Unavailable evidence blocks the case. Examine the actual passages and legal applicability. Retrieval alone cannot establish accuracy. The first run writes a decision template containing the snapshot ID. Move the blank template aside before installing the signed decision.

The reviewer uses the ID from the copy they reviewed. Example paths assume a new signed decision file.

```sh
python -m lifeguard.reference_review decide --review run1/legislative_review_pack.json \
  --snapshot-id REVIEWED_ID --reviewer alice --reviewer-key /private/reviewer \
  --decision accept --days 2 --notes "Replace with the actual rationale" --output signed.json
python -m lifeguard.reference_review record --decision signed.json --allowed-signers /trusted/reviewers
```

The registrar installs the signed JSON at the configured decision path, normally `run1/legislative_review_decision.json`. Preserve previous files. Recording a later deferral, rejection or acceptance for the same case supersedes the earlier record. To withdraw a current acceptance, sign the same snapshot with `--decision revoke --withdraws REVIEW_ID` and register the resulting new file. The register checks signature, chronology and review ID. A superseded decision cannot be registered again.

## Release and audit

The operator supplies their own signing key. The release HMAC key is separate. Store keys outside the workspace and exchange verifier material securely.

```sh
export LIFEGUARD_OPERATOR=bob
export LIFEGUARD_OPERATOR_KEY=/private/operator
python -m lifeguard release --spec spec.json --evidence run1/events.jsonl \
  --output release1 --signing-key-file /private/release.key
python -m lifeguard compliance-pack-verify --pack release1/compliance_pack \
  --signing-key-file /private/release.key
```

A reviewer chooses one to seven days, with seven as the default. Live captures expire after seven days. An implicit assessment date also expires at the next UTC day. These are local workflow settings, not statutory deadlines. Changed evidence, expired approvals and changed governance rules require fresh review. An authenticated operator countersigns the decision before release. Keep the archived public trust files separately from the pack.

Historical verification checks the archived snapshot, release signature, reviewer signature and signed operator timestamp against the separately trusted role files from release time. It requires no active register or live provider. It cannot authorise a new release. Earlier v2 example packs use their original single reviewer signature and have no operator attestation. Older unsigned decisions never authorise a new governed release.

The audit log records commands after successful argument parsing, including missing inputs and configuration failures. If the audit destination cannot be written, restore access before continuing. The register is a local deployment component. Do not operate multiple unsynchronised copies for the same case.
