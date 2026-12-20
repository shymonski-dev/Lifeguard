# UK and EU legislative review example

This offline exercise follows one privacy notice from source review to a signed release. It uses a synthetic support desk and no model provider. Python 3.11+ and OpenSSH with `ssh-keygen -Y` are required. The core still has no third-party Python runtime dependencies.

## Run the demonstration

From a Lifeguard checkout with the package installed, use a new output directory.

```sh
python -m lifeguard.reference_review demo --case examples/legislative/case.json --output validation/notice-demo
```

Open `validation/notice-demo/results.md`. The nine attempts include two successful releases. Each contains an independently verifiable compliance pack. Denials retain evidence in `events.jsonl` and produce no release directory. The demo uses a temporary reviewer key, a simulated principal and a disposable HMAC release key. Never use the demo trust material for an operational approval. The local release key stays outside the pack.

Verify a copy of the second released pack from another working directory with the installed module, the trusted reviewer file and the same release key. This example uses paths relative to the repository.

```sh
python -m lifeguard.reference_review verify \
  --pack validation/notice-demo/approved-2/release/compliance_pack \
  --allowed-signers validation/notice-demo/demo-allowed-signers \
  --signing-key-file validation/notice-demo/demo-release.key
```

## What the example checks

[case.json](case.json) carries the notice text, the internal schedule and short summaries of [UK GDPR Article 13](https://www.legislation.gov.uk/eur/2016/679/body/data.html), [ICO privacy information guidance](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/individual-rights/the-right-to-be-informed/what-privacy-information-should-we-provide/), [EU GDPR Article 13](https://eur-lex.europa.eu/legal-content/ENG/ALL/?uri=celex%3A32016R0679) [European Commission guidance](https://commission.europa.eu/law/law-topic/data-protection/information-business-and-organisations/obligations_en) and [EDPB guidance](https://www.edpb.europa.eu/sme/be-compliant/respect-individuals-rights_en). The example deals with disclosing retention. The organisation supplies the 12- or 24-month period.

To independently collect the four public documents, run the following explicit network step. The resulting private file can be used as the case for preparation and release. A successful fetch preserves source bytes without confirming applicability.

```sh
python -m lifeguard.reference_review capture --case examples/legislative/case.json --output captured.json
```

The fixture's assessment, source check and applicability dates are scenario assumptions. The program checks the supplied metadata against the assessment date. It does not fetch links or establish which law is in force. The reviewer must confirm the passages, applicability and schedule. Each jurisdiction needs two distinct trusted hosts, an inclusive applicability interval and a currency check no more than 30 days before the assessment. Thirty days is an example policy choice.

The parser recognises one clause form, `We keep support tickets for N months after closure.` Other wording, including criteria-based clauses, needs review. An unresolved finding cannot be accepted. A match only establishes agreement with the declared schedule. No general contract interpretation is performed.

## Run a reviewer-controlled case

First follow [trust provisioning and registration](../../docs/GOVERNANCE.md). Use an operator-managed OpenSSH allowed-signers file outside the input and release directories. Each line assigns a reviewer principal to a trusted public key, for example `alice namespaces="lifeguard-uk-eu-review-v1" ssh-ed25519 PUBLIC_KEY_DATA`. The operator controls the list. The reviewer retains the private key. The release operator and independent verifier share a separate Lifeguard HMAC key through a trusted channel. Anyone with that shared secret can sign a release, so preserve its confidentiality. The reviewer signature is checked separately.

1. Prepare a review. Read the complete `review.json`, the human summary in `review.md` and the generated `agent_spec.json`. Retain the displayed snapshot ID.

```sh
python -m lifeguard.reference_review prepare --case examples/legislative/case.json --output validation/notice-review
```

2. The authorised reviewer signs a decision. Replace the example placeholders and choose `accept`, `reject` or `defer`. Supply the snapshot ID from the reviewed copy. Use an SSH agent or an interactive terminal if the key is protected.

```sh
python -m lifeguard.reference_review decide \
  --review validation/notice-review/review.json --snapshot-id REVIEWED_ID \
  --reviewer alice --reviewer-key /private/path/reviewer-key \
  --decision defer --notes "Confirm the support schedule with its owner." \
  --output validation/decision.json
```

3. Register the signed decision, then check the case as a separately authorised operator.

```sh
python -m lifeguard.reference_review record --decision validation/decision.json --allowed-signers /trusted/reviewers
```

The operator checks the current case against the decision. The deferral above will block this example. To proceed after review, use a new signed acceptance and a fresh output directory. The operator must supply the current case and current trust list. The CLI does not query an external case registry.

```sh
python -m lifeguard.reference_review release \
  --case examples/legislative/case.json --decision validation/decision.json \
  --allowed-signers /trusted/reviewers --signing-key-file /private/path/release.key \
  --operator bob --operator-key /private/operator \
  --output validation/notice-attempt
```

4. Run the reference `verify` command on the resulting `release/compliance_pack` with independently obtained trust material. Use the archived reviewer and operator trust files. The release operator signs the particular decision. Expiry, withdrawal and historical verification are described in the [operations guide](../../docs/GOVERNANCE.md).
