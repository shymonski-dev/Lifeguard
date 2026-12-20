from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
sys.path.insert(0, str(SRC_ROOT))


import json
import subprocess
from email.message import Message

import pytest


@pytest.fixture
def review_keys(tmp_path, monkeypatch):
    from lifeguard.governance import register
    trusted = tmp_path / "trusted"
    for principal, suffix in (("alice", ""), ("bob", ".operators")):
        key = tmp_path / principal
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        Path(str(trusted) + suffix).write_text(principal + " " + key.with_suffix(".pub").read_text())
    register(trusted, initialize=True)
    monkeypatch.setenv("LIFEGUARD_REVIEWERS", str(trusted))
    monkeypatch.setenv("LIFEGUARD_OPERATOR", "bob")
    monkeypatch.setenv("LIFEGUARD_OPERATOR_KEY", str(tmp_path / "bob"))
    monkeypatch.setenv("LIFEGUARD_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    return trusted


@pytest.fixture
def live_decision(tmp_path, review_keys, monkeypatch):
    from lifeguard.governance import register, sign
    from lifeguard.legislative_review import payload_sha256

    class Response:
        status = 200
        headers = Message()
        headers["Content-Type"] = "text/plain"

        def read(self, size):
            return b"Synthetic original passage from an independent retrieval."

    class Transport:
        def __init__(self, host, timeout):
            self.host = host

        def request(self, method, path, headers):
            assert method == "GET"

        def getresponse(self):
            return Response()

        def close(self):
            pass

    monkeypatch.setattr("lifeguard.source_evidence.HTTPSConnection", Transport)

    def approve():
        pack = json.loads((tmp_path / "legislative_review_pack.json").read_text())
        assert len(pack["captures"]) == 4
        record = sign(pack, payload_sha256(pack), "alice", "accept", "Fixture only", tmp_path / "alice")
        register(review_keys, record)
        (tmp_path / "legislative_review_decision.json").write_text(json.dumps(record))
        return record

    return approve
