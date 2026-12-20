from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest

from lifeguard import governance as gov
from lifeguard.cli import main
from lifeguard.legislative_review import LegislativeReviewError, payload_sha256
from lifeguard.reference_case import snapshot
from lifeguard.reference_review import release, verify
from lifeguard.source_evidence import retrieve

CASE = Path(__file__).resolve().parents[1] / "examples/legislative/case.json"


@pytest.fixture
def approved(tmp_path, review_keys):
    case = json.loads(CASE.read_text())
    pack = snapshot(case)
    record = gov.sign(pack, payload_sha256(pack), "alice", "accept", "Test review", tmp_path / "alice")
    gov.register(review_keys, record)
    decision = tmp_path / "decision.json"
    decision.write_text(json.dumps(record))
    key = tmp_path / "hmac"
    key.write_text("test-only-disposable-release-key")

    def issue(name, operator="bob", operator_key="bob"):
        return release(case, decision, review_keys, key, tmp_path / name,
                       operator, tmp_path / operator_key)

    return issue, pack, record, key


@pytest.mark.parametrize("transition", ["expired", "revoke", "reject", "defer"])
def test_closed_approval_blocks_new_release_but_preserves_history(
    transition, approved, review_keys, tmp_path, monkeypatch
):
    issue, pack, record, key = approved
    first = issue("original")
    if transition == "expired":
        later = gov.now() + timedelta(days=8)
        monkeypatch.setattr(gov, "now", lambda: later)
    else:
        event = gov.sign(pack, payload_sha256(pack), "alice", transition, "Review changed",
                         tmp_path / "alice", withdraws=record["review_id"])
        gov.register(review_keys, event)
        with pytest.raises(LegislativeReviewError):
            gov.register(review_keys, record)
    with pytest.raises(LegislativeReviewError, match="expired|superseded|revoked"):
        issue("blocked")
    assert not (tmp_path / "blocked/release").exists()
    # The historical pack should not need today's rules or a writable decision register.
    monkeypatch.setattr(gov, "snapshot", lambda *_: pytest.fail("Current policy used for history"))
    Path(str(review_keys) + ".sqlite3").unlink()
    assert verify(tmp_path / "original/release/compliance_pack", review_keys, key) == first


def test_separate_roles_and_distinct_keys(approved, review_keys, tmp_path):
    issue, *_ = approved
    with pytest.raises(LegislativeReviewError):
        issue("wrong-key", "bob", "alice")
    Path(str(review_keys) + ".operators").write_text("bob " + (tmp_path / "alice.pub").read_text())
    with pytest.raises(LegislativeReviewError, match="distinct"):
        issue("same-key", "bob", "alice")
    assert not (tmp_path / "same-key/release").exists()


def test_invalid_input_has_auditable_failure(tmp_path, monkeypatch):
    audit = tmp_path / "audit.jsonl"
    monkeypatch.setenv("LIFEGUARD_AUDIT_LOG", str(audit))
    assert main(["legislative-review", "--spec", str(tmp_path / "missing"),
                 "--evidence", str(tmp_path / "events.jsonl")]) == 1
    assert [json.loads(row)["status"] for row in audit.read_text().splitlines()] == ["start", "fail"]


def test_capture_policy_before_any_network(monkeypatch):
    monkeypatch.setattr("lifeguard.source_evidence.HTTPSConnection", lambda *_a, **_kw: pytest.fail())
    for url in ("http://ico.org.uk/", "https://example.org/", "https://edpb.europa.eu/"):
        with pytest.raises(LegislativeReviewError):
            retrieve(url, "United Kingdom")
