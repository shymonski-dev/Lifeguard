"""Run the offline UK/EU legislative reference workflow."""

from __future__ import annotations

import argparse
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import tempfile

from .compliance_pack import verify_compliance_pack
from .legislative_review import LegislativeReviewError, load_json_file, payload_sha256
from .reference_case import NAMESPACE, reference_spec, snapshot
from .governance import OPERATOR_SCOPE, register, sign as sign_decision
from .evidence_store import EvidenceStore
from .release_workflow import default_release_workflow


def _write(path, obj):
    with path.open("x", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False, allow_nan=False)
        f.write("\n")


def prepare(case, output):
    pack = snapshot(case)
    output.mkdir(parents=True, exist_ok=False)
    _write(output / "review.json", pack)
    _write(output / "agent_spec.json", reference_spec(case["as_of"]).to_dict())
    lines = [
        "# UK and EU privacy notice review", "",
        "Original source bytes attached." if case.get("captures") else "Metadata exercise only. No original source bytes attached.", "",
        "Offline exercise with synthetic applicability and source-check dates.", "",
        f"Assessment date {case['as_of']} · Revision {case['document']['revision']}", "",
        f"Snapshot ID \u0060{payload_sha256(pack)}\u0060", "",
        "## Notice under review", "",
        f"{case['document']['id']} · {case['document']['clause']}", "", case["document"]["text"], "",
        f"Internal schedule {case['schedule']['id']} specifies "
        f"{case['schedule']['months_after_closure']} months after closure.", "",
    ]
    for finding in pack["findings"]:
        lines += ["", f"## {finding['jurisdiction']} · {finding['status']}", ""]
        lines += ["- " + issue for issue in finding["issues"]]
        for i in finding["source_indexes"]:
            source = case["sources"][i]
            lines += [f"- [{source['reference']}]({source['url']}) — {source['summary']} "
                      f"Checked {source.get('checked_on') or 'unknown'}. "
                      f"Scenario window {source.get('applies_from') or 'unknown'} to "
                      f"{source.get('applies_until') or 'unknown'}."]
    lines += ["", "## Reviewer questions", "",
              "Does the notice accurately describe the approved schedule? Are the sources "
              "applicable on the assessment date? Record your reasons for accepting, "
              "deferring or rejecting this version.", "", pack["limits"]]
    (output / "review.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"snapshot_id": payload_sha256(pack), "eligible": pack["eligible"],
            "review": str(output / "review.md")}


def verify(pack, signers, release_key):
    report = verify_compliance_pack(pack_dir=pack, signing_key_file=release_key, reviewer_signers=signers)
    if not report.passed:
        raise LegislativeReviewError("Verification failed. " + " ".join(report.failures))
    manifest = load_json_file(pack / "release_manifest.json")
    if (manifest["agent_spec"]["legislative_review"].get("review_mode") != "uk_eu_reference"
            or not manifest.get("legislative_review", {}).get("require_human_decision")):
        raise LegislativeReviewError("Expected a signed UK/EU reference release.")
    return {"verified": True, "files": report.checked_files,
            "snapshot_id": manifest["legislative_review"]["decision"]["pack_sha256"]}


def release(case, decision_path, signers, release_key, output, operator=None, operator_key=None):
    output.mkdir(parents=True, exist_ok=False)
    log = EvidenceStore(output / "events.jsonl")
    log.append("release.request", "start", {"mode": "uk_eu_reference"})
    try:
        return _release(case, decision_path, signers, release_key, output, operator, operator_key)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        log.append("release.denied", "fail", {"category": type(exc).__name__})
        raise


def _release(case, decision_path, signers, release_key, output, operator, operator_key):
    """Recompute from the current inputs and retain evidence of denied attempts."""
    pack = snapshot(case)
    spec = reference_spec(case["as_of"])
    _write(output / "legislative_review_pack.json", pack)
    if not signers.is_file() or not release_key.is_file():
        raise LegislativeReviewError("Both reviewer trust and release key files are required.")
    if decision_path is not None and decision_path.is_file():
        _write(output / "legislative_review_decision.json", load_json_file(decision_path))
    workflow = default_release_workflow(output / "events.jsonl")
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        staged = Path(tmp)  # Same depth as the final release for relative evidence paths.
        result = workflow.run(spec, output_dir=staged, signing_mode="hmac",
                              signing_key_file=release_key, reviewer_signers=signers,
                              operator=operator, operator_key=operator_key)
        if not result.passed:
            failures = [r.message for r in result.verification_report.results if not r.passed]
            raise LegislativeReviewError("Blocked. " + (" ".join(failures) or str(result.failure_reason)))
        verified = verify(staged / "compliance_pack", signers, release_key)
        staged.rename(output / "release")
    return verified


def demo(case, output):
    """Exercise both paths with disposable credentials and explicitly simulated decisions."""
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    principal = "simulated-reviewer"
    signers = output / "demo-allowed-signers"
    key = output / "demo-release.key"
    with os.fdopen(
        os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
    ) as stream:
        stream.write(os.urandom(32).hex().encode())
    results = {}

    def attempt(label, current, decision, expected_block=""):
        destination = output / label
        try:
            status = release(current, decision, signers, key, destination, "demo-operator", operator_key)
        except LegislativeReviewError as exc:
            if not expected_block or expected_block not in str(exc) or (destination / "release").exists():
                raise
            results[label] = {"blocked": True, "reason": str(exc)}
        else:
            if expected_block:
                raise RuntimeError(f"Expected denial for {label}")
            results[label] = status

    with tempfile.TemporaryDirectory() as tmp:
        ssh_key = Path(tmp) / "demo"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", principal,
                        "-f", str(ssh_key)], check=True, timeout=30)
        public = ssh_key.with_suffix(".pub").read_text(encoding="utf-8")
        signers.write_text(f'{principal} namespaces="{NAMESPACE}" {public}', encoding="utf-8")

        operator_key = Path(tmp) / "operator"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "demo-operator",
                        "-f", str(operator_key)], check=True, timeout=30)
        Path(str(signers) + ".operators").write_text(
            f'demo-operator namespaces="{OPERATOR_SCOPE}" ' + operator_key.with_suffix(".pub").read_text())
        register(signers, initialize=True)

        def decide(name, current, choice="accept"):
            data = snapshot(current)
            record = sign_decision(data, payload_sha256(data), principal, choice,
                                   "Simulated decision for the offline exercise only.", ssh_key)
            register(signers, record)
            path = output / (name + ".json")
            _write(path, record)
            return path

        prepare(case, output / "review-1")
        attempt("missing-decision", case, None, "Missing reviewer decision")
        attempt("deferred", case, decide("deferral", case, "defer"), "signed acceptance")
        first = decide("accept-1", case)
        attempt("approved-1", case, first)
        amended = deepcopy(case)
        amended["sources"][0]["summary"] += " The reviewer must confirm any exception."
        attempt("changed-evidence", amended, first, "Fresh approval required")
        revised = deepcopy(case)
        revised["document"]["revision"] += 1
        revised["document"]["text"] = "We keep support tickets for 24 months after closure."
        prepare(revised, output / "conflict")
        attempt("conflicting-schedule", revised, first, "Unresolved findings")
        revised["schedule"].update(id="SUPPORT-02", months_after_closure=24)
        _write(output / "revised-case.json", revised)
        prepare(revised, output / "review-2")
        attempt("old-approval", revised, first, "Fresh approval required")
        second = decide("accept-2", revised)
        attempt("approved-2", revised, second)
        incomplete = deepcopy(revised)
        incomplete["sources"].pop()
        if "captures" in incomplete:
            incomplete["captures"].pop()
        attempt("missing-source", incomplete, second, "Unresolved findings")
        attempt("rejected", revised, decide("rejection", revised, "reject"), "signed acceptance")
    report = {"simulation": True, "provider_calls": 0, "outcomes": results}
    _write(output / "results.json", report)
    lines = [
        "# UK and EU legislative review exercise", "",
        "**Two verified releases and seven blocked attempts.** All reviewer decisions "
        "and applicability dates are simulated. No provider was contacted.", "",
        "1. [Original notice](review-1/review.md) — the 12-month notice agrees with the internal schedule.",
        "2. [Conflict](conflict/review.md) — the notice changes to 24 months while the schedule still says 12.",
        "3. [Revised notice](review-2/review.md) — both now say 24 months. The old approval is no longer valid.", "",
        "| Attempt | Result | Evidence |", "| --- | --- | --- |",
    ]
    for label, outcome in results.items():
        if outcome.get("verified"):
            detail = f"Verified {outcome['files']} files"
            link = f"[Signed manifest]({label}/release/compliance_pack/release_manifest.json)"
        else:
            detail = outcome["reason"]
            link = f"[Decision log]({label}/events.jsonl)"
        lines.append(f"| {label} | {detail} | {link} |")
    lines += ["", "The signed snapshots and decisions are in the respective compliance packs. "
             "The dates model a historical assessment. These results establish workflow behaviour only."]
    (output / "results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("capture", "prepare", "decide", "release", "verify", "demo", "init-register", "record"):
        cmd = actions.add_parser(name)
        if name in ("capture", "prepare", "release", "demo"):
            cmd.add_argument("--case", type=Path, required=True)
        if name in ("init-register", "record"):
            cmd.add_argument("--allowed-signers", type=Path, required=True)
            if name == "record":
                cmd.add_argument("--decision", type=Path, required=True)
            continue
        if name != "verify":
            cmd.add_argument("--output", type=Path, required=True)
        if name == "decide":
            cmd.add_argument("--review", type=Path, required=True)
            cmd.add_argument("--snapshot-id", required=True)
            cmd.add_argument("--reviewer", required=True)
            cmd.add_argument("--decision", choices=("accept", "defer", "reject", "revoke"), required=True)
            cmd.add_argument("--withdraws")
            cmd.add_argument("--days", type=int, default=7)
            cmd.add_argument("--notes", required=True)
            cmd.add_argument("--reviewer-key", type=Path, required=True)
        if name in ("release", "verify"):
            cmd.add_argument("--allowed-signers", type=Path, required=True)
            cmd.add_argument("--signing-key-file", type=Path, required=True)
        if name == "release":
            cmd.add_argument("--operator", required=True)
            cmd.add_argument("--operator-key", type=Path, required=True)
            cmd.add_argument("--decision", type=Path, required=True)
        if name == "verify":
            cmd.add_argument("--pack", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        audit = EvidenceStore(Path(os.getenv("LIFEGUARD_AUDIT_LOG", "validation/governance-events.jsonl")))
        audit.append("governance." + args.action, "start", {})
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Audit log unavailable. {exc}\n")
    try:
        if args.action == "init-register":
            register(args.allowed_signers, initialize=True)
            result = {"initialized": True}
        elif args.action == "record":
            decision = load_json_file(args.decision)
            register(args.allowed_signers, decision)
            result = {"registered": decision["review_id"], "decision": decision["decision"]}
        elif args.action == "verify":
            result = verify(args.pack, args.allowed_signers, args.signing_key_file)
        elif args.action == "decide":
            record = sign_decision(load_json_file(args.review), args.snapshot_id, args.reviewer,
                                   args.decision, args.notes, args.reviewer_key, days=args.days, withdraws=args.withdraws)
            _write(args.output, record)
            result = {"decision": args.decision, "review_id": record["review_id"]}
        else:
            case = load_json_file(args.case)
            if args.action == "capture":
                from .source_evidence import retrieve
                snapshot(case)
                case["captures"] = [retrieve(s["url"], s["jurisdiction"]) for s in case["sources"]]
                snapshot(case)
                _write(args.output, case)
                result = {"sources": len(case["captures"]), "case": str(args.output)}
            elif args.action == "prepare":
                result = prepare(case, args.output)
            elif args.action == "demo":
                result = demo(case, args.output)
            else:
                result = release(case, args.decision, args.allowed_signers,
                                 args.signing_key_file, args.output, args.operator, args.operator_key)
    except (OSError, ValueError, subprocess.SubprocessError, KeyError, TypeError) as exc:
        audit.append("governance." + args.action, "fail", {"category": type(exc).__name__})
        parser.exit(1, f"Review failed. {exc}\n")
    audit.append("governance." + args.action, "pass", {"id": result.get("review_id", result.get("registered", result.get("snapshot_id")))})
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
