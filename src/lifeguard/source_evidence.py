"""Retrieve bounded public evidence separately from provider-generated text."""
import base64
from dataclasses import asdict
from datetime import timedelta
import hashlib
from http.client import HTTPSConnection, HTTPException
from urllib.parse import urlsplit

from .governance import now, timestamp
from .legislative_review import LegislativeReviewError, payload_sha256
from .policy_compiler import compile_policy
from .trust_source_profiles import load_managed_trust_source_profiles

LIMIT = 2_000_000
DOMAINS = {
    "United Kingdom": {"legislation.gov.uk", "ico.org.uk", "gov.uk", "parliament.uk"},
    "European Union": {"eur-lex.europa.eu", "edpb.europa.eu", "ec.europa.eu", "europarl.europa.eu", "commission.europa.eu"},
}


def retrieve(url, region):
    parts = urlsplit(url)
    host = (parts.hostname or "").removeprefix("www.")
    if (parts.scheme != "https" or parts.netloc != parts.hostname or host not in DOMAINS[region]
            or any(c.isspace() for c in url)):
        raise LegislativeReviewError("Source outside the approved HTTPS hosts.")
    conn = HTTPSConnection(parts.hostname, timeout=10)
    try:
        conn.request("GET", (parts.path or "/") + ("?" + parts.query if parts.query else ""),
                     headers={"Accept-Encoding": "identity", "User-Agent": "Lifeguard-Review/1.2"})
        response = conn.getresponse()
        media = response.headers.get_content_type()
        if response.status != 200 or media not in {"text/html", "text/plain", "application/pdf"}:
            raise LegislativeReviewError("Source unavailable, redirected or unsupported.")
        data = response.read(LIMIT + 1)
        if not data.strip() or len(data) > LIMIT:
            raise LegislativeReviewError("Source empty or over 2 MB.")
        return dict(url=url, media=media, retrieved_at=now().isoformat(),
                    sha256=hashlib.sha256(data).hexdigest(), content=base64.b64encode(data).decode())
    except (HTTPException, OSError) as exc:
        raise LegislativeReviewError("Could not retrieve legislative source.") from exc
    finally:
        conn.close()


def rules(spec):
    profiles = load_managed_trust_source_profiles(spec.legislative_review.trust_profile_file or None)
    return {"profiles": [asdict(p) for p in profiles], "compiled": asdict(compile_policy(spec))}


def collect(spec, pack):
    pack.update(scope="live-v3", version=3, regions=list(spec.legal_context.jurisdictions),
                eligible=False, rules=rules(spec), captures=[])
    if pack.get("jurisdiction_errors"):
        return
    for report in pack["jurisdictions"]:
        region = {"UK": "United Kingdom", "EU": "European Union"}.get(report["jurisdiction"], report["jurisdiction"])
        if region not in DOMAINS:
            raise LegislativeReviewError("Unsupported jurisdiction for source capture.")
        for citation in report["citations"]:
            pack["captures"].append(retrieve(citation["url"], region))
    pack["eligible"] = True
    validate_live(spec, pack)


def validate_live(spec, pack):
    if (pack.get("scope") != "live-v3" or pack.get("jurisdiction_errors")
            or payload_sha256(pack.get("rules")) != payload_sha256(rules(spec))
            or [r["jurisdiction"] for r in pack["jurisdictions"]] != list(spec.legal_context.jurisdictions)):
        raise LegislativeReviewError("Review inputs or policy changed. Refresh the evidence.")
    if not spec.legal_context.compliance_target_date and pack.get("assessment_date") != now().date().isoformat():
        raise LegislativeReviewError("Default assessment day has changed. Refresh required.")
    urls = [c["url"] for r in pack["jurisdictions"] for c in r["citations"]]
    if not urls or [c["url"] for c in pack["captures"]] != urls:
        raise LegislativeReviewError("Incomplete source evidence.")
    for item in pack["captures"]:
        if not timedelta(0) <= now() - timestamp(item["retrieved_at"]) <= timedelta(days=7):
            raise LegislativeReviewError("Source capture expired. Refresh required.")
        if hashlib.sha256(base64.b64decode(item["content"], validate=True)).hexdigest() != item["sha256"]:
            raise LegislativeReviewError("Archived source mismatch.")
