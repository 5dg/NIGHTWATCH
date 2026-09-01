"""NIGHTWATCH: safe external attack-surface intelligence API."""

from datetime import UTC, datetime
from typing import Literal
from uuid import uuid4

from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field

app = FastAPI(
    title="NIGHTWATCH",
    version="0.1.0",
    description="Submitted-observation attack-surface intelligence without active scanning.",
)
assets: list[dict] = []
REQUIRED_SECURITY_HEADERS = {
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
}


class AssetObservation(BaseModel):
    scope_domain: str = Field(min_length=3, max_length=253)
    asset: str = Field(min_length=3, max_length=253)
    asset_type: Literal["domain", "subdomain", "web_service", "cloud_service", "repository"]
    authorized_scope: bool = False
    source: str = Field(min_length=2, max_length=80)
    internet_exposed: bool = True
    technologies: list[str] = Field(default_factory=list, max_length=30)
    security_headers: list[str] = Field(default_factory=list, max_length=30)
    tls_version: str | None = Field(default=None, max_length=30)
    admin_interface: bool = False


@app.get("/api/health")
def health() -> dict[str, str | bool]:
    return {
        "status": "operational",
        "service": "nightwatch",
        "collection_mode": "submitted_observations_only",
        "active_scanning_enabled": False,
        "network_activity_performed": False,
    }


@app.post("/api/assets", status_code=status.HTTP_201_CREATED)
def create_asset(observation: AssetObservation) -> dict:
    if not observation.authorized_scope:
        raise HTTPException(status_code=403, detail="Explicit scope authorization is required.")
    scope = observation.scope_domain.strip().lower().rstrip(".")
    asset_name = observation.asset.strip().lower().rstrip(".")
    if asset_name != scope and not asset_name.endswith(f".{scope}"):
        raise HTTPException(status_code=422, detail="Asset is outside the declared scope domain.")

    supplied_headers = {header.strip().lower() for header in observation.security_headers}
    missing_headers = sorted(REQUIRED_SECURITY_HEADERS - supplied_headers)
    findings = []
    if observation.internet_exposed:
        findings.append({"id": "internet-exposed-service", "severity": "low", "score": 20})
    findings.extend(
        {
            "id": f"missing-{header}",
            "severity": "low",
            "score": 10,
        }
        for header in missing_headers
    )
    if observation.admin_interface:
        findings.append({"id": "public-admin-interface", "severity": "high", "score": 30})
    if observation.tls_version in {"SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}:
        findings.append({"id": "legacy-tls-version", "severity": "medium", "score": 20})

    score = min(100, sum(finding["score"] for finding in findings))
    technologies = sorted(set(observation.technologies))
    previous = next(
        (item for item in assets if item["scope_domain"] == scope and item["asset"] == asset_name),
        None,
    )
    previous_technologies = set(previous["technologies"]) if previous else set()
    previous_findings = {finding["id"] for finding in previous["findings"]} if previous else set()
    record = {
        "id": str(uuid4()),
        "scope_domain": scope,
        "asset": asset_name,
        "asset_type": observation.asset_type,
        "scope_validated": True,
        "source": observation.source,
        "internet_exposed": observation.internet_exposed,
        "technologies": technologies,
        "security_headers": sorted(supplied_headers),
        "tls_version": observation.tls_version,
        "findings": findings,
        "risk": {
            "score": score,
            "classification": "high" if score >= 70 else "medium" if score >= 40 else "low",
        },
        "change": {
            "is_new_asset": previous is None,
            "added_technologies": sorted(set(technologies) - previous_technologies),
            "removed_technologies": sorted(previous_technologies - set(technologies)),
            "new_finding_ids": sorted(
                {finding["id"] for finding in findings} - previous_findings
            ),
        },
        "observed_at": datetime.now(UTC).isoformat(),
        "safety": {
            "submitted_observation_only": True,
            "active_scanning_performed": False,
            "network_activity_performed": False,
        },
    }
    assets.insert(0, record)
    return record


@app.get("/api/assets")
def list_assets() -> dict:
    return {
        "total": len(assets),
        "items": assets,
        "summary": {
            "high_risk": sum(item["risk"]["classification"] == "high" for item in assets),
            "internet_exposed": sum(item["internet_exposed"] for item in assets),
            "collection_mode": "submitted_observations_only",
        },
    }


@app.get("/api/reports/latest")
def latest_report() -> dict:
    priority_asset = max(assets, key=lambda item: item["risk"]["score"], default=None)
    score = round(sum(item["risk"]["score"] for item in assets) / len(assets)) if assets else 0
    return {
        "assets_observed": len(assets),
        "overall_risk": {
            "score": score,
            "classification": "high" if score >= 70 else "medium" if score >= 40 else "low",
        },
        "priority_asset": priority_asset,
        "recommendations": [
            "Validate high-risk findings against the authoritative asset inventory.",
            "Confirm exposure through an approved assessment workflow before remediation.",
        ],
        "safety": {
            "submitted_observation_only": True,
            "active_scanning_performed": False,
            "network_activity_performed": False,
        },
    }
