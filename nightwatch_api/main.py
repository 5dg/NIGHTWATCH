"""NIGHTWATCH: safe external attack-surface intelligence API."""

import os
import re
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import uuid4

from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field, StrictBool

app = FastAPI(
    title="NIGHTWATCH",
    version="0.1.0",
    description="Submitted-observation attack-surface intelligence without active scanning.",
)
assets: list[dict] = []
MAX_ASSETS = 500
HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
BoundedText = Annotated[str, Field(min_length=1, max_length=100)]
REQUIRED_SECURITY_HEADERS = {
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
}


def canonical_hostname(value: str) -> str:
    try:
        hostname = value.strip().rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise HTTPException(status_code=422, detail="Invalid hostname.") from None
    labels = hostname.split(".")
    if len(labels) < 2 or len(hostname) > 253 or any(not HOST_LABEL.fullmatch(label) for label in labels):
        raise HTTPException(status_code=422, detail="Invalid hostname.")
    return hostname


def configured_scopes() -> set[str]:
    values = os.getenv("NIGHTWATCH_ALLOWED_SCOPES", "example.com").split(",")
    return {canonical_hostname(value) for value in values if value.strip()}


def trim_assets() -> None:
    del assets[MAX_ASSETS:]


class AssetObservation(BaseModel):
    scope_domain: str = Field(min_length=3, max_length=253)
    asset: str = Field(min_length=3, max_length=253)
    asset_type: Literal["domain", "subdomain", "web_service", "cloud_service", "repository"]
    authorized_scope: StrictBool = False
    source: str = Field(min_length=2, max_length=80)
    internet_exposed: StrictBool = True
    technologies: list[BoundedText] = Field(default_factory=list, max_length=30)
    security_headers: list[BoundedText] = Field(default_factory=list, max_length=30)
    tls_version: str | None = Field(default=None, max_length=30)
    admin_interface: StrictBool = False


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
    scope = canonical_hostname(observation.scope_domain)
    asset_name = canonical_hostname(observation.asset)
    if scope not in configured_scopes():
        raise HTTPException(status_code=403, detail="Scope is not registered by the service.")
    if asset_name != scope and not asset_name.endswith(f".{scope}"):
        raise HTTPException(status_code=422, detail="Asset is outside the declared scope domain.")

    supplied_headers = {header.strip().lower() for header in observation.security_headers if header.strip()}
    technologies = sorted({technology.strip().lower() for technology in observation.technologies if technology.strip()})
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
    if observation.admin_interface and observation.internet_exposed:
        findings.append({"id": "public-admin-interface", "severity": "high", "score": 30})
    if observation.tls_version in {"SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}:
        findings.append({"id": "legacy-tls-version", "severity": "medium", "score": 20})

    score = min(100, sum(finding["score"] for finding in findings))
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
    trim_assets()
    return record


@app.get("/api/assets")
def list_assets() -> dict:
    trim_assets()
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
    trim_assets()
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
