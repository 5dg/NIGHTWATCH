"""NIGHTWATCH: safe external attack-surface intelligence API."""

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from functools import lru_cache
from typing import Annotated, Literal

from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field, StrictBool

from nightwatch_api.findings import (
    assess_risk,
    build_findings,
    check_security_headers,
    check_tls_version,
    classify,
)
from nightwatch_api.hostnames import (
    InvalidHostname,
    ScopeConfigurationError,
    canonical_hostname,
    canonical_scope,
    is_in_scope,
    parse_allowed_scopes,
)
from nightwatch_api.inventory import Inventory, InventoryFull

MAX_ASSETS = 2000
MAX_HISTORY = 500
SAFETY = {
    "submitted_observation_only": True,
    "active_scanning_performed": False,
    "network_activity_performed": False,
}
BoundedText = Annotated[str, Field(min_length=1, max_length=100)]
Hostname = Annotated[str, Field(min_length=3, max_length=254)]

assets = Inventory(MAX_ASSETS, MAX_HISTORY)
cached_allowed_scopes = lru_cache(maxsize=1)(parse_allowed_scopes)


def configured_scopes() -> frozenset[str]:
    return cached_allowed_scopes(os.getenv("NIGHTWATCH_ALLOWED_SCOPES"))


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    configured_scopes()
    yield


app = FastAPI(
    title="NIGHTWATCH",
    version="0.1.0",
    description="Submitted-observation attack-surface intelligence without active scanning.",
    lifespan=lifespan,
)


class AssetObservation(BaseModel):
    scope_domain: Hostname
    asset: Hostname
    asset_type: Literal["domain", "subdomain", "web_service", "cloud_service", "repository"]
    authorized_scope: StrictBool = False
    source: str = Field(min_length=2, max_length=80)
    internet_exposed: StrictBool = True
    technologies: list[BoundedText] = Field(default_factory=list, max_length=30)
    security_headers: list[BoundedText] = Field(default_factory=list, max_length=30)
    tls_version: str | None = Field(default=None, max_length=30)
    admin_interface: StrictBool = False


def normalized_names(values: list[str]) -> list[str]:
    return sorted({value.strip().lower() for value in values if value.strip()})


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
    try:
        allowed_scopes = configured_scopes()
    except ScopeConfigurationError:
        raise HTTPException(
            status_code=503, detail="The server's NIGHTWATCH_ALLOWED_SCOPES setting is invalid."
        ) from None
    try:
        scope = canonical_scope(observation.scope_domain)
    except InvalidHostname as error:
        raise HTTPException(status_code=422, detail=f"Invalid hostname in scope_domain: {error}") from None
    try:
        hostname = canonical_hostname(observation.asset)
    except InvalidHostname as error:
        raise HTTPException(status_code=422, detail=f"Invalid hostname in asset: {error}") from None
    if scope not in allowed_scopes:
        raise HTTPException(status_code=403, detail="Scope is not registered by the service.")
    if not is_in_scope(hostname, scope):
        raise HTTPException(status_code=422, detail="Asset is outside the declared scope domain.")

    normalized = {
        "scope_domain": scope,
        "asset": hostname,
        "asset_type": observation.asset_type,
        "scope_validated": True,
        "source": observation.source,
        "internet_exposed": observation.internet_exposed,
        "admin_interface": observation.admin_interface,
        "technologies": normalized_names(observation.technologies),
        "security_headers": normalized_names(observation.security_headers),
        "tls_version": observation.tls_version,
        "checks": {
            "security_headers": check_security_headers(observation.asset_type, observation.internet_exposed),
            "tls_version": check_tls_version(observation.tls_version),
        },
    }
    findings = build_findings(normalized)
    try:
        return assets.record(
            {**normalized, "findings": findings, "risk": assess_risk(findings), "safety": SAFETY}
        )
    except InventoryFull:
        raise HTTPException(
            status_code=507,
            detail=f"The inventory already holds its limit of {assets.max_assets} assets. "
            "Known assets can still be updated.",
        ) from None


@app.get("/api/assets")
def list_assets() -> dict:
    snapshot = assets.snapshot()
    return {
        "total": len(snapshot.history),
        "items": snapshot.history,
        "assets": snapshot.current,
        "summary": {
            "assets_observed": len(snapshot.current),
            "high_risk": sum(item["risk"]["classification"] == "high" for item in snapshot.current),
            "internet_exposed": sum(item["internet_exposed"] for item in snapshot.current),
            "observations_dropped": snapshot.dropped,
            "collection_mode": "submitted_observations_only",
        },
    }


@app.get("/api/reports/latest")
def latest_report() -> dict:
    current = assets.snapshot().current
    priority_asset = max(current, key=lambda item: item["risk"]["score"], default=None)
    score = round(sum(item["risk"]["score"] for item in current) / len(current)) if current else 0
    return {
        "assets_observed": len(current),
        "overall_risk": {"score": score, "classification": classify(score)},
        "priority_asset": priority_asset,
        "recommendations": [
            "Validate high-risk findings against the authoritative asset inventory.",
            "Confirm exposure through an approved assessment workflow before remediation.",
        ],
        "safety": SAFETY,
    }
