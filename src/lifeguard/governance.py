"""Signed legislative decisions and an operator-controlled local decision register."""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
from uuid import uuid4

from .legislative_review import LegislativeReviewError, payload_sha256, spec_sha256
from .reference_case import NAMESPACE, _fields, _message, _require, _ssh, snapshot

OPERATOR_SCOPE = "lifeguard-release-v1"
MAX_DAYS = 7


def now():
    return datetime.now(timezone.utc)


def timestamp(value):
    dt = datetime.fromisoformat(value)
    _require(dt.tzinfo is not None, "Timezone required.")
    return dt


def trust(path=None):
    path = path or os.getenv("LIFEGUARD_REVIEWERS")
    _require(path, "Missing external reviewer trust file.")
    return Path(path).resolve()


def roles(path):
    """Use exact principals and distinct public keys. Reject wildcard/group entries."""
    seen = set()
    for file in (path, Path(str(path) + ".operators")):
        lines = file.read_text(encoding="utf-8").splitlines()
        keys = set()
        for line in lines:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            fields = line.split()
            if len(fields) > 1 and fields[1].startswith("namespaces="):
                fields.pop(1)
            _require(len(fields) >= 3 and re.fullmatch(r"[A-Za-z0-9_.@-]+", fields[0])
                     and fields[1] == "ssh-ed25519", "Use individual Ed25519 principals.")
            keys.update((fields[0].casefold(), fields[2]))
        _require(keys and not keys.intersection(seen), "Reviewer and operator identities and keys must be distinct.")
        seen.update(keys)


def verify_signature(body, signature, path, principal, namespace):
    _require(isinstance(signature, str) and re.fullmatch(r"[A-Za-z0-9_.@-]+", principal),
             "Missing signature or invalid principal.")
    with tempfile.TemporaryDirectory() as tmp:
        sig = Path(tmp) / "decision.sig"
        sig.write_text(signature, encoding="utf-8")
        _ssh(["verify", "-f", str(path), "-I", principal, "-n", namespace, "-s", str(sig)], body)


def authenticate(record, path):
    _require(isinstance(record, dict) and record.get("version") == 3, "Current signed decision required.")
    _fields(record, "review_signature", "reviewed_by", "review_id", "reviewed_at", "notes",
            "expires_at", "pack_sha256", "spec_sha256", "spec_name")
    _require(record.get("decision") in ("accept", "defer", "reject", "revoke"), "Unknown decision.")
    body = dict(record)
    signature = body.pop("review_signature")
    verify_signature(body, signature, path, body["reviewed_by"], NAMESPACE)
    start, end = timestamp(body["reviewed_at"]), timestamp(body["expires_at"])
    _require(start < end <= start + timedelta(days=MAX_DAYS), "Invalid approval lifetime.")
    return start, end


def register(path, decision=None, *, initialize=False, expected=None):
    """Append a signed event once. A superseded decision cannot be registered again."""
    path = trust(path)
    roles(path)
    if decision is not None:
        start, end = authenticate(decision, path)
        _require(start <= now() < end, "Decision expired or future dated.")
    db = Path(str(path) + ".sqlite3")
    try:
        if initialize:
            with db.open("xb"):
                pass
            db.chmod(0o600)
        with closing(sqlite3.connect(db.as_uri() + "?mode=rw", uri=True)) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            if initialize:
                conn.execute("CREATE TABLE history (seq INTEGER PRIMARY KEY, id TEXT UNIQUE, subject TEXT, event TEXT)")
                return
            entry = decision if decision is not None else expected
            last = conn.execute("SELECT event FROM history WHERE subject=? ORDER BY seq DESC LIMIT 1",
                                (entry["spec_name"],)).fetchone()
            previous = json.loads(last[0]) if last else None
            if decision is None:
                _require(previous == expected, "Approval is unregistered, superseded or revoked.")
                return
            if previous:
                _require(start > timestamp(previous["reviewed_at"]), "Decision superseded or already registered.")
            if decision["decision"] == "revoke":
                _require(previous and previous["decision"] == "accept" and
                         previous["pack_sha256"] == decision["pack_sha256"] and
                         previous["review_id"] == decision.get("withdraws"), "Current approval required.")
            conn.execute("INSERT INTO history(id,subject,event) VALUES (?,?,?)",
                         (decision["review_id"], decision["spec_name"], _message(decision).decode()))
    except sqlite3.Error as exc:
        raise LegislativeReviewError("Decision register unavailable or duplicate event.") from exc


def sign(pack, snapshot_id, reviewer, choice, notes, key, *, days=MAX_DAYS, withdraws=None):
    _require(payload_sha256(pack) == snapshot_id, "The reviewed snapshot changed.")
    _require(type(days) is int and 1 <= days <= MAX_DAYS, "Choose 1 to 7 days.")
    _require(re.fullmatch(r"[A-Za-z0-9_.@-]+", reviewer) and notes.strip(), "Reviewer and rationale required.")
    if pack.get("scope") == NAMESPACE:
        _require(_message(snapshot(pack["case"])) == _message(pack), "Regenerate review findings.")
    else:
        _require(pack.get("scope") == "live-v3", "Unknown review format.")
    _require(choice in ("accept", "defer", "reject", "revoke"), "Unknown decision.")
    _require(choice != "accept" or pack["eligible"], "Unresolved findings block acceptance.")
    start = now()
    body = dict(version=3, decision=choice, reviewed_by=reviewer, review_id=str(uuid4()),
                reviewed_at=start.isoformat(), expires_at=(start + timedelta(days=days)).isoformat(),
                notes=notes, spec_name=pack["spec_name"], spec_sha256=pack["spec_sha256"],
                pack_sha256=snapshot_id, jurisdictions=pack["regions"])
    if choice == "revoke":
        _require(withdraws, "Specify the review ID to withdraw.")
        body["withdraws"] = withdraws
    return {**body, "review_signature": _ssh(["sign", "-f", str(Path(key).resolve()), "-n", NAMESPACE], body)}


def check_review(spec, pack, decision, allowed_signers, *, historical_at=None):
    path = trust(allowed_signers)
    roles(path)
    _require(isinstance(pack, dict) and pack.get("eligible") is True, "Unresolved findings block release.")
    _require(isinstance(decision, dict) and decision.get("pack_sha256") == payload_sha256(pack)
             and decision.get("spec_sha256") == pack.get("spec_sha256") == spec_sha256(spec)
             and decision.get("spec_name") == spec.name
             and decision.get("jurisdictions") == list(spec.legal_context.jurisdictions),
             "Decision does not match this review snapshot. Fresh approval required.")
    start, end = authenticate(decision, path)
    _require(decision["decision"] == "accept", "A signed acceptance is required.")
    _require(start <= (historical_at or now()) < end, "Approval expired or not yet valid.")
    if historical_at is None:
        if spec.legislative_review.review_mode == "uk_eu_reference":
            _require(_message(snapshot(pack["case"])) == _message(pack), "Reference policy changed.")
        else:
            from .source_evidence import validate_live
            validate_live(spec, pack)
        register(path, expected=decision)


def countersign(decision, path, operator=None, key=None):
    path = trust(path)
    operator = operator or os.getenv("LIFEGUARD_OPERATOR")
    key = key or os.getenv("LIFEGUARD_OPERATOR_KEY")
    _require(operator and key, "Separate operator credentials required.")
    body = dict(operator=operator, decision_sha256=payload_sha256(decision), at=now().isoformat())
    signature = _ssh(["sign", "-f", str(Path(key).resolve()), "-n", OPERATOR_SCOPE], body)
    receipt = {**body, "signature": signature}
    verify_operator(receipt, decision, path)
    register(path, expected=decision)
    _require(now() < timestamp(decision["expires_at"]), "Approval expired during release.")
    return receipt


def verify_operator(receipt, decision, path):
    _require(isinstance(receipt, dict) and receipt.get("decision_sha256") == payload_sha256(decision),
             "Operator receipt does not match the decision.")
    _fields(receipt, "operator", "signature", "at")
    body = dict(receipt)
    signature = body.pop("signature")
    verify_signature(body, signature, Path(str(trust(path)) + ".operators"), body["operator"], OPERATOR_SCOPE)
    return timestamp(body["at"])


def authenticate_legacy(spec_payload, pack, record, path):
    """Read-only verification for the v2 reference demo without operator credentials."""
    _require(record.get("pack_sha256") == payload_sha256(pack)
             and record.get("spec_sha256") == payload_sha256(spec_payload), "Legacy review mismatch.")
    body = dict(record)
    signature = body.pop("review_signature")
    verify_signature(body, signature, trust(path), body["reviewed_by"], NAMESPACE)
