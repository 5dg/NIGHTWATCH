import re
from unicodedata import normalize

MAXIMUM_SCORE = 100
SCORES = {
    "internet-exposed-service": 20,
    "missing": 10,
    "legacy-tls-version": 20,
    "unrecognized-tls-version": 10,
    "public-admin-interface": 30,
}
REQUIRED_SECURITY_HEADERS = {
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
}
WEB_ASSET_TYPES = {"domain", "subdomain", "web_service"}
LEGACY_VERSIONS = {"SSL 1.0", "SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1"}
CURRENT_VERSIONS = {"TLS 1.2", "TLS 1.3"}
VERSION_SPELLING = re.compile(
    r"(?:(?P<protocol>ssl|tls)[\s_/-]*)?"
    r"(?:(?:version|ver|v)[\s_.-]*)?"
    r"(?P<major>[0-9])(?:\s*[._]\s*(?P<minor>[0-9])|(?P<joined_minor>[0-9]))?"
)


def normalize_tls_version(value: str) -> str | None:
    match = VERSION_SPELLING.fullmatch(normalize("NFKC", value).strip().lower())
    if match is None or (match["joined_minor"] and not match["protocol"]):
        return None
    protocol = (match["protocol"] or "tls").upper()
    version = f"{protocol} {match['major']}.{match['minor'] or match['joined_minor'] or '0'}"
    return version if version in LEGACY_VERSIONS | CURRENT_VERSIONS else None


def check_tls_version(value: str | None) -> dict:
    if value is None or not value.strip():
        return {"status": "not_reported", "normalized_version": None}
    version = normalize_tls_version(value)
    if version is None:
        return {"status": "unrecognized", "normalized_version": None}
    return {"status": "legacy" if version in LEGACY_VERSIONS else "current", "normalized_version": version}


def check_security_headers(asset_type: str, internet_exposed: bool) -> dict:
    if asset_type not in WEB_ASSET_TYPES:
        return {
            "status": "not_applicable",
            "reason": f"Browser security headers are not expected from the asset type {asset_type}.",
        }
    if not internet_exposed:
        return {"status": "not_applicable", "reason": "The asset is not reported as internet exposed."}
    return {"status": "evaluated", "reason": f"The asset is an internet-exposed {asset_type}."}


def build_findings(observation: dict) -> list[dict]:
    findings = []
    if observation["internet_exposed"]:
        findings.append(
            {
                "id": "internet-exposed-service",
                "severity": "low",
                "score": SCORES["internet-exposed-service"],
                "reason": "The asset is reported as reachable from the internet.",
                "evidence": {"internet_exposed": True},
            }
        )
    if observation["checks"]["security_headers"]["status"] == "evaluated":
        findings.extend(
            {
                "id": f"missing-{header}",
                "severity": "low",
                "score": SCORES["missing"],
                "reason": f"The observation of this exposed web asset does not list the {header} header.",
                "evidence": {
                    "missing_header": header,
                    "observed_security_headers": observation["security_headers"],
                },
            }
            for header in sorted(REQUIRED_SECURITY_HEADERS - set(observation["security_headers"]))
        )
    if observation["admin_interface"] and observation["internet_exposed"]:
        findings.append(
            {
                "id": "public-admin-interface",
                "severity": "high",
                "score": SCORES["public-admin-interface"],
                "reason": "An administrative interface is reported on an internet-exposed asset.",
                "evidence": {"admin_interface": True, "internet_exposed": True},
            }
        )
    tls = observation["checks"]["tls_version"]
    tls_evidence = {
        "tls_version": observation["tls_version"],
        "normalized_version": tls["normalized_version"],
    }
    if tls["status"] == "legacy":
        findings.append(
            {
                "id": "legacy-tls-version",
                "severity": "medium",
                "score": SCORES["legacy-tls-version"],
                "reason": f"The reported protocol version is {tls['normalized_version']}, which is older than TLS 1.2.",
                "evidence": tls_evidence,
            }
        )
    if tls["status"] == "unrecognized":
        findings.append(
            {
                "id": "unrecognized-tls-version",
                "severity": "low",
                "score": SCORES["unrecognized-tls-version"],
                "reason": "The reported TLS version could not be interpreted, so it needs review.",
                "evidence": tls_evidence,
            }
        )
    return findings


def classify(score: int) -> str:
    return "high" if score >= 70 else "medium" if score >= 40 else "low"


def assess_risk(findings: list[dict]) -> dict:
    uncapped_score = sum(finding["score"] for finding in findings)
    score = min(MAXIMUM_SCORE, uncapped_score)
    return {
        "score": score,
        "classification": classify(score),
        "uncapped_score": uncapped_score,
        "maximum_score": MAXIMUM_SCORE,
        "cap_applied": uncapped_score > MAXIMUM_SCORE,
        "contributions": [
            {"finding_id": finding["id"], "score": finding["score"]} for finding in findings
        ],
    }
