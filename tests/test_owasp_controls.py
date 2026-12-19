from __future__ import annotations

import json

from lifeguard.owasp_controls import (
    build_badge_material,
    evaluate_control_matrix_file,
)


def test_default_control_matrix_has_required_mappings() -> None:
    summary = evaluate_control_matrix_file()
    assert summary.passed is True
    assert summary.required_count == 20
    assert summary.mapped_count == 15
    assert summary.documented_count == 20
    assert summary.coverage_percent == 75.0
    assert "LLM09" in summary.out_of_scope_ids
    assert summary.missing_ids == ()


def test_control_matrix_fails_when_required_mapping_is_missing(tmp_path) -> None:
    matrix_file = tmp_path / "matrix.json"
    payload = {
        "framework_version": "test",
        "controls": [
            {
                "id": "LLM01",
                "name": "Prompt Injection",
                "mapped_by": ["runtime_policy_middleware"],
                "tests": ["tests/test_runtime_policy_middleware.py"],
            }
        ],
    }
    matrix_file.write_text(json.dumps(payload), encoding="utf-8")
    summary = evaluate_control_matrix_file(matrix_file)
    assert summary.passed is False
    assert "LLM02" in summary.missing_ids


def test_badge_material_includes_evidence_identifier() -> None:
    summary = evaluate_control_matrix_file()
    badge = build_badge_material(summary=summary, evidence_run_id="run-123")
    assert badge["passed"] is True
    assert badge["coverage_percent"] == 75.0
    assert badge["label"] == "OWASP category mappings"
    assert "not certification" in badge["scope"]
    assert badge["evidence_run_id"] == "run-123"


def test_legacy_matrix_keeps_historical_framework_identifiers() -> None:
    from pathlib import Path
    summary = evaluate_control_matrix_file(
        Path(__file__).resolve().parents[1] / "docs/compliance/legacy_control_matrix.json"
    )
    assert summary.passed is True
    assert summary.required_count == 18
    assert summary.coverage_percent == 100.0


def test_out_of_scope_disposition_requires_explicit_rationale(tmp_path) -> None:
    from lifeguard.owasp_controls import default_control_matrix_path
    payload = json.loads(default_control_matrix_path().read_text())
    category = next(item for item in payload["controls"] if item["status"] == "out_of_scope")
    category.pop("rationale")
    matrix = tmp_path / "matrix.json"
    matrix.write_text(json.dumps(payload))
    assert evaluate_control_matrix_file(matrix).passed is False
