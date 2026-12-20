"""Frozen UK/EU retention-notice review. All dates in the case are scenario inputs."""

from __future__ import annotations

from dataclasses import asdict
from datetime import date
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit

from .legislative_review import (
    LegislativeReviewError, payload_sha256,
    spec_sha256,
)
from .policy_compiler import compile_policy
from .spec_schema import (
    AgentSpec, DataScope, LegalContext, LegislativeReviewSettings, SecurityRequirements, ToolSpec,
)
from .trust_source_profiles import default_trust_source_profile_path, load_managed_trust_source_profiles


NAMESPACE = "lifeguard-uk-eu-review-v1"
JURISDICTIONS = ("United Kingdom", "European Union")
CLAUSE = re.compile(r"We keep support tickets for ([1-9][0-9]{0,2}) months after closure\.")
MAX_CHECK_AGE = 30


def _require(ok, reason):
    if not ok:
        raise LegislativeReviewError(reason)


def _date(value):
    _require(isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value),
             "Expected an explicit YYYY-MM-DD date.")
    return date.fromisoformat(value)


def _fields(obj, *names):
    _require(isinstance(obj, dict) and all(isinstance(obj.get(k), str) and obj[k].strip()
                                         for k in names), f"Required text fields: {', '.join(names)}")


def reference_spec(as_of: str) -> AgentSpec:
    return AgentSpec(
        name="uk-eu-retention-reference",
        description="Offline reference review of a synthetic support desk privacy notice.",
        risk_level="medium",
        tools=(ToolSpec(name="read_notice", command="cat /workspace/notice.txt", timeout_seconds=15),),
        data_scope=DataScope(read_paths=("/workspace/notice.txt",), write_paths=(), allowed_hosts=()),
        runtime_environment="local", max_runtime_seconds=300, budget_limit_usd=1.0,
        security_requirements=SecurityRequirements(
            goals=("Restrict access to the declared notice.", "Release only reviewed evidence."),
            threat_actors=("Unauthorised approver.", "Operator using outdated evidence."),
            evidence_requirements=("Dated jurisdiction findings.", "Signed reviewer decision."),
        ),
        legal_context=LegalContext(
            jurisdictions=JURISDICTIONS, intended_use="Review a synthetic retention notice.",
            compliance_target_date=as_of, data_categories=("Support tickets",),
        ),
        legislative_review=LegislativeReviewSettings(enabled=True, review_mode="uk_eu_reference"),
    )


def snapshot(case: dict) -> dict:
    """Derive all findings from inputs. Operational timestamps stay outside the snapshot."""
    _fields(case, "scenario", "as_of")
    as_of = _date(case["as_of"])
    spec = reference_spec(case["as_of"])
    document, schedule = case.get("document"), case.get("schedule")
    _fields(document, "id", "clause", "text")
    _fields(schedule, "id")
    _require(type(document.get("revision")) is int and document["revision"] > 0,
             "A positive document revision is required.")
    months = schedule.get("months_after_closure")
    _require(type(months) is int and 1 <= months <= 999, "Invalid internal schedule.")
    match = CLAUSE.fullmatch(document["text"].strip())
    disclosed = int(match[1]) if match else None
    status = "unresolved" if not match else "match" if disclosed == months else "conflict"
    sources = case.get("sources")
    _require(isinstance(sources, list), "A list of dated sources is required.")
    profiles = {p.profile_id: p for p in load_managed_trust_source_profiles(
        default_trust_source_profile_path()
    )}
    profile_ids = (spec.legislative_review.united_kingdom_trust_profile_id,
                   spec.legislative_review.european_union_trust_profile_id)
    findings = []
    for source in sources:
        _fields(source, "jurisdiction", "reference", "summary", "url")
        _require(source["jurisdiction"] in JURISDICTIONS, "Unknown jurisdiction.")
    for jurisdiction, pid in zip(JURISDICTIONS, profile_ids):
        _require(pid in profiles, f"Missing managed profile {pid}.")
        profile = profiles[pid]
        domains, issues, references = set(), [], []
        for index, source in enumerate(sources):
            if source["jurisdiction"] != jurisdiction:
                continue
            references.append(index)
            url = urlsplit(source["url"])
            host = (url.hostname or "").removeprefix("www.")
            if url.scheme != "https" or url.netloc != url.hostname or host not in profile.high_trust_domains:
                issues.append(f"Source {index + 1} is outside the trusted domains.")
                continue
            domains.add(host)
            try:
                checked, start, end = (_date(source.get(k)) for k in
                                       ("checked_on", "applies_from", "applies_until"))
            except ValueError:
                issues.append(f"Source {index + 1} has missing or invalid dates.")
                continue
            if not start <= as_of <= end:
                issues.append(f"Source {index + 1} is outside its declared applicability window.")
            if not 0 <= (as_of - checked).days <= MAX_CHECK_AGE:
                issues.append(f"Source {index + 1} requires a new currency check.")
        if len(domains) < max(2, profile.min_independent_trusted_domains_by_risk[spec.risk_level]):
            issues.append("Two distinct trusted source domains are required.")
        findings.append({
            "jurisdiction": jurisdiction, "profile": pid, "profile_sha256": payload_sha256(asdict(profile)),
            "source_indexes": references, "issues": issues, "clause": document["clause"],
            "disclosed_months": disclosed, "scheduled_months": months,
            "status": "unresolved" if issues else status,
        })
    if "captures" in case:
        import base64
        import hashlib
        captures = case["captures"]
        _require(isinstance(captures, list) and len(captures) == len(sources), "Missing capture.")
        for source, item in zip(sources, captures):
            _fields(item, "url", "retrieved_at", "content", "sha256")
            _require(item["url"] == source["url"] and
                     hashlib.sha256(base64.b64decode(item["content"], validate=True)).hexdigest() == item["sha256"],
                     "Source archive mismatch.")
    return {
        "version": 3, "spec_name": spec.name, "regions": list(JURISDICTIONS),
        "rules": {"profiles": [asdict(profiles[k]) for k in profile_ids],
                  "compiled": asdict(compile_policy(spec))},
        "scope": NAMESPACE, "case": case, "spec_sha256": spec_sha256(spec),
        "document_sha256": payload_sha256(document), "findings": findings,
        "policy_sha256": payload_sha256(asdict(compile_policy(spec))),
        "source_check_max_age_days": MAX_CHECK_AGE,
        "eligible": all(f["status"] == "match" for f in findings),
        "limits": "Synthetic dates and inputs. The duration comes from the internal schedule. "
                  "Confirm source applicability and the notice wording before deciding.",
    }


def _message(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _ssh(args, body):
    try:
        result = subprocess.run(["ssh-keygen", "-Y", *args], input=_message(body),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise LegislativeReviewError("OpenSSH signing tool unavailable or timed out.") from exc
    _require(result.returncode == 0, "Reviewer signing or signature verification failed.")
    return result.stdout.decode()
