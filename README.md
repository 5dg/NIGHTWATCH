# NIGHTWATCH

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)
![Mode](https://img.shields.io/badge/collection-submitted--only-55D59E)
![License](https://img.shields.io/badge/license-MIT-9D73FF)

## What NIGHTWATCH is for

**NIGHTWATCH is a backend-only external attack-surface intelligence API for authorized asset inventories and defensive exposure review.** It accepts observations collected through an organization’s approved inventory, assessment, or intelligence process; validates that each asset belongs to the declared domain scope; normalizes technology and security-control metadata; produces explainable exposure findings; calculates a deterministic risk score; and records changes between observations.

NIGHTWATCH addresses a fundamental defensive problem:

> Security teams cannot assess externally visible assets they do not know about, and they cannot prioritize those assets without consistent evidence and scope controls.

The current product is intentionally a **submitted-observation system**, not an active scanner. It gives asset-management, SOC, detection-engineering, and security-assessment tooling a stable API for normalizing approved observations and turning them into a reviewable inventory.

> **Strict boundary:** NIGHTWATCH performs no DNS queries, certificate lookups, HTTP requests, port scans, repository searches, cloud enumeration, vulnerability exploitation, or target interaction. A caller must explicitly assert authorization, and each submitted asset must belong to the declared scope domain.

## Current capabilities

- Typed domain, subdomain, web-service, cloud-service, and repository observations
- Strict boolean `authorized_scope: true` server-side requirement
- Canonical hostname validation and domain-label scope enforcement before an asset is accepted
- Server-configured scope registry through `NIGHTWATCH_ALLOWED_SCOPES`
- Caller-supplied technology fingerprint normalization
- Deterministic findings for internet exposure, missing baseline security headers, legacy TLS, and public admin interfaces
- Explainable risk scores and low/medium/high classifications
- Newest-first observation inventory and aggregate metrics
- Change intelligence for new assets, added/removed technologies, and newly observed findings
- Priority reporting for the highest-risk submitted asset
- Explicit evidence that no active scanning or network activity was performed
- OpenAPI documentation, automated tests, dependency locking, wheel packaging, Docker configuration, and CI

## What NIGHTWATCH does not do

NIGHTWATCH is not a mass scanner, subdomain brute-forcer, exploit framework, vulnerability scanner, credential-testing system, unauthorized OSINT collector, or replacement for an enterprise attack-surface-management platform. It does not prove that a finding is exploitable. Its score is a deterministic prioritization heuristic over caller-supplied observations.

## Observation model

A caller submits:

- `scope_domain`: the authorized organizational root domain;
- `asset`: an exact domain or a subdomain within that scope;
- `asset_type`: domain, subdomain, web service, cloud service, or repository;
- `source`: provenance of the approved observation;
- internet-exposure status;
- caller-observed technologies;
- caller-observed security headers;
- TLS version; and
- whether an administrative interface was observed.

NIGHTWATCH normalizes names to lowercase, deduplicates technology/header values, validates scope, and returns findings with individual score contributions.

## Deterministic risk model

| Finding | Score contribution | Meaning |
|---|---:|---|
| Internet-exposed service | 20 | The caller reports that the asset is publicly reachable. |
| Missing required security header | 10 each | One of CSP, HSTS, or X-Content-Type-Options was not supplied in the observation. |
| Legacy TLS version | 20 | The observation reports SSLv3 or TLS 1.0/1.1. |
| Public admin interface | 30 | The caller reports an internet-exposed administrative interface. |

Scores are capped at 100 and classified as low (`0–39`), medium (`40–69`), or high (`70–100`). This is a review queue, not a vulnerability verdict.

## Intelligence flow

```text
Approved inventory / assessment / intelligence source
                         │
                         ▼
             Explicit scope authorization
                         │
                         ▼
                Domain-suffix validation
                         │
                         ▼
           Metadata normalization and deduplication
                         │
             ┌───────────┴───────────┐
             ▼                       ▼
     Exposure finding engine   Change comparison engine
             │                       │
             └───────────┬───────────┘
                         ▼
             Risk classification and report API
```

## API

OpenAPI documentation is exposed at `/docs`.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/health` | Declares submitted-observation-only and no-scan mode. |
| `POST` | `/api/assets` | Validates and records one authorized asset observation. |
| `GET` | `/api/assets` | Returns observation history and aggregate inventory metrics. |
| `GET` | `/api/reports/latest` | Returns overall risk and the highest-priority asset. |

### Submit an observation

Set `NIGHTWATCH_URL` to the deployment base URL.

```bash
curl -X POST "$NIGHTWATCH_URL/api/assets" \
  -H 'content-type: application/json' \
  -d '{
    "scope_domain":"example.com",
    "asset":"api.example.com",
    "asset_type":"subdomain",
    "authorized_scope":true,
    "source":"approved-inventory",
    "internet_exposed":true,
    "technologies":["nginx","FastAPI"],
    "security_headers":["strict-transport-security"],
    "tls_version":"TLSv1.2",
    "admin_interface":false
  }'
```

The output includes normalized metadata, findings, risk, change intelligence, provenance, timestamp, and non-scanning safety markers.

## State behavior

The MVP keeps at most 500 submitted observations in process memory. This makes it self-contained and easy to demonstrate, but observations reset when the service restarts. The API is unauthenticated and should be operated only in a controlled environment. Production deployment requires a durable repository, migrations, retention controls, authentication, tenant isolation, and an immutable audit trail.

`NIGHTWATCH_ALLOWED_SCOPES` is a comma-separated server-side registry of root domains the API will accept. It defaults to the reserved demonstration scope `example.com`; deployments must explicitly configure their approved organizational scopes.

The response safety fields describe the NIGHTWATCH code path taken for that record; they are not independent network-monitoring or audit evidence.

## Run and verify

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --group dev
uv run uvicorn nightwatch_api.main:app
```

```bash
uv run pytest -q
uv run python -m compileall -q nightwatch_api
uv build
```

## Roadmap

### Phase 1 — Submitted-observation intelligence (complete)

- [x] Explicit authorization and domain-scope validation
- [x] Typed asset observations with provenance
- [x] Technology/header normalization
- [x] Explainable exposure findings and deterministic risk score
- [x] Inventory metrics, priority reports, and observation change intelligence
- [x] Explicit non-scanning safety contract
- [x] Tests, packaging, Docker configuration, and CI

### Phase 2 — Durable asset and scope management

- [ ] SQLite development repository and PostgreSQL production adapter
- [ ] Authorized scope registry with owners, approval history, and expiration
- [ ] Canonical asset identity, deduplication, tags, business criticality, and ownership
- [ ] Immutable observation timeline and analyst dispositions
- [ ] Database migrations, retention policies, exports, and backups
- [ ] Authentication, service identities, roles, and tenant isolation

### Phase 3 — Approved passive intelligence connectors

- [ ] Certificate-transparency import connector
- [ ] DNS snapshot import and historical-diff connector
- [ ] Cloud asset inventory and public repository metadata imports
- [ ] Provider allowlists, quotas, timeouts, caching, redaction, and audit metadata
- [ ] Connector provenance and confidence on every observation
- [ ] No active probing as an implicit side effect of passive imports

### Phase 4 — Bounded assessment orchestration

- [ ] Separately operated assessment workers with explicit target allowlists
- [ ] Signed jobs, per-run authorization, concurrency limits, and maintenance windows
- [ ] HTTP header/TLS evidence collection through approved policies
- [ ] Strict request budgets, rate limits, egress controls, and immutable logs
- [ ] Clear distinction between observed evidence and inferred risk

### Phase 5 — Detection and intelligence engineering

- [ ] Version-aware technology lifecycle and exposure intelligence
- [ ] STIX/TAXII-compatible asset/finding export
- [ ] Change alerts and regression policies for new assets or weakened controls
- [ ] Correlation with approved PHANTOM, BLACKBOX, SPECTER, and SENTINEL outputs
- [ ] Evidence-backed remediation recommendations with analyst approval

### Phase 6 — Operational hardening

- [ ] Asynchronous queues with backpressure and retry policy
- [ ] API quotas, request-size limits, structured logs, metrics, and readiness probes
- [ ] Threat model, privacy review, disaster recovery, and security testing
- [ ] Signed releases, SBOM generation, dependency scanning, and deployment guidance

Future development must not add uncontrolled scanning, target interaction, exploitation, credential testing, or autonomous remediation.

## Project structure

```text
nightwatch/
├── nightwatch_api/
│   ├── main.py       # API contracts, scope validation, findings, changes, and reports
│   └── __init__.py
├── tests/
├── .github/workflows/
├── Dockerfile
├── pyproject.toml
└── uv.lock
```

## Responsible use

NIGHTWATCH is for authorized external-asset inventory, defensive assessments, and security education. The maintainer does not authorize unauthorized discovery or scanning. Each operator is responsible for permissions, scope definitions, organizational policy, and applicable law.

NIGHTWATCH is released under the [MIT License](LICENSE).
