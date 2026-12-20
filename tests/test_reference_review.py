from __future__ import annotations

import json
from pathlib import Path
import subprocess

import pytest

from lifeguard.compliance_pack import verify_compliance_pack
from lifeguard.evidence_store import EvidenceStore
from lifeguard.legislative_review import LegislativeReviewError, payload_sha256
from lifeguard.reference_case import snapshot
from lifeguard.reference_review import demo, main, release, verify
from lifeguard.spec_schema import AgentSpec, ConfigValidationError


ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "examples/legislative/case.json"


@pytest.fixture
def case():
    return json.loads(CASE.read_text())


@pytest.mark.parametrize("field,value", [
    ("checked_on", None), ("checked_on", "2026-11-01"), ("checked_on", "2026-12-21"),
    ("applies_from", "2027-01-01"), ("applies_until", "2026-12-19"),
    ("applies_until", "2026-02-30"), ("url", "https://example.org/guidance"),
    ("url", "https://ico.org.uk/another-source"),
])
def test_required_source_must_be_applicable_current_and_independent(case, field, value):
    case["sources"][0][field] = value
    result = snapshot(case)
    assert [r["status"] for r in result["findings"]] == ["unresolved", "match"]
    assert not result["eligible"]


def test_notice_scope_and_calendar(case):
    case["document"]["text"] = "The period depends on the purpose."
    assert {f["status"] for f in snapshot(case)["findings"]} == {"unresolved"}
    case["as_of"] = ""
    with pytest.raises(ValueError):
        snapshot(case)


def test_reference_demo_uses_real_gates_and_no_provider(case, tmp_path, monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("The offline reference cannot query a provider.")

    monkeypatch.setattr("lifeguard.live_intelligence.LiveIntelligenceClient.collect_latest", unexpected)
    root = tmp_path / "demo"
    outcomes = demo(case, root)["outcomes"]
    for label in ("missing-decision", "deferred", "rejected", "conflicting-schedule",
                  "old-approval", "changed-evidence", "missing-source"):
        assert outcomes[label]["blocked"]
        assert not (root / label / "release").exists()
        assert EvidenceStore(root / label / "events.jsonl").verify_chain().passed
    assert outcomes["approved-1"]["verified"] and outcomes["approved-2"]["verified"]
    assert outcomes["approved-1"]["snapshot_id"] != outcomes["approved-2"]["snapshot_id"]
    assert outcomes["approved-1"]["snapshot_id"] == payload_sha256(snapshot(case))
    assert all(f["status"] == "conflict" for f in json.loads(
        (root / "conflict/review.json").read_text())["findings"])
    pack = root / "approved-2/release/compliance_pack"
    key = root / "demo-release.key"
    assert not verify_compliance_pack(pack_dir=pack, signing_key_file=key).passed
    other = tmp_path / "other-signers"
    other.write_text((root / "demo-allowed-signers").read_text().replace(
        "simulated-reviewer", "different-reviewer"))
    Path(str(other) + ".operators").write_bytes(Path(str(root / "demo-allowed-signers") + ".operators").read_bytes())
    with pytest.raises(LegislativeReviewError, match="signature verification failed"):
        verify(pack, other, key)
    with pytest.raises(LegislativeReviewError, match="signature verification failed"):
        release(case, root / "accept-1.json", other, key, tmp_path / "denied")
    assert not (tmp_path / "denied/release").exists()
    spec = json.loads((pack / "agent_spec.json").read_text())
    spec["legislative_review"]["require_human_decision"] = False
    with pytest.raises(ConfigValidationError):
        AgentSpec.from_dict(spec)


def test_operator_cli_review_and_independent_verification(tmp_path, monkeypatch):
    monkeypatch.setenv("LIFEGUARD_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    key = tmp_path / "reviewer"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    trusted = tmp_path / "trusted"
    trusted.write_text("test-reviewer " + key.with_suffix(".pub").read_text())
    operator = tmp_path / "operator"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(operator)], check=True)
    Path(str(trusted) + ".operators").write_text("bob " + operator.with_suffix(".pub").read_text())
    assert main(["init-register", "--allowed-signers", str(trusted)]) == 0
    release_key = tmp_path / "release-key"
    release_key.write_bytes(b"disposable-local-test-key")
    out = tmp_path / "review"
    assert main(["prepare", "--case", str(CASE), "--output", str(out)]) == 0
    doc = out / "review.json"
    snapshot_id = payload_sha256(json.loads(doc.read_text()))
    decision = tmp_path / "decision.json"
    args = ["decide", "--review", str(doc), "--reviewer", "test-reviewer",
            "--reviewer-key", str(key), "--decision", "accept", "--notes", "Test only",
            "--output", str(decision), "--snapshot-id"]
    with pytest.raises(SystemExit) as exc:
        main([*args, "different-review"])
    assert exc.value.code == 1 and not decision.exists()
    assert main([*args, snapshot_id]) == 0
    assert main(["record", "--allowed-signers", str(trusted), "--decision", str(decision)]) == 0
    auth = ["--allowed-signers", str(trusted), "--signing-key-file", str(release_key)]
    for index in range(2):
        dest = tmp_path / str(index)
        assert main(["release", "--case", str(CASE), "--decision", str(decision),
                     "--operator", "bob", "--operator-key", str(operator), "--output", str(dest), *auth]) == 0
        pack = dest / "release/compliance_pack"
        assert main(["verify", "--pack", str(pack), *auth]) == 0
        assert json.loads((pack / "legislative_review_pack.json").read_text()) == json.loads(doc.read_text())
        manifest = json.loads((pack / "release_manifest.json").read_text())
        assert (dest / "release" / manifest["verification"]["evidence_path"]).resolve() == dest / "events.jsonl"
