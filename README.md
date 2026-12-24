# NIGHTWATCH

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)
![Mode](https://img.shields.io/badge/collection-submitted--only-55D59E)
![License](https://img.shields.io/badge/license-MIT-9D73FF)

## What NIGHTWATCH is for

**NIGHTWATCH is a backend-only external attack-surface intelligence API for authorized asset inventories and defensive exposure review.** It accepts observations collected through an organization’s approved inventory, assessment, or intelligence process; validates that each asset belongs to the declared domain scope; normalizes technology and security-control metadata; produces exposure findings with their reason and evidence; calculates a deterministic risk score; keeps the current state of every asset; and records changes between observations.

NIGHTWATCH addresses a fundamental defensive problem:

> Security teams cannot assess externally visible assets they do not know about, and they cannot prioritize those assets without consistent evidence and scope controls.

The current product is intentionally a **submitted-observation system**, not an active scanner. It gives asset-management, SOC, detection-engineering, and security-assessment tooling a stable API for normalizing approved observations and turning them into a reviewable inventory.

> **Strict boundary:** NIGHTWATCH performs no DNS queries, certificate lookups, HTTP requests, port scans, repository searches, cloud enumeration, vulnerability exploitation, or target interaction. A caller must explicitly assert authorization, and each submitted asset must belong to the declared scope domain.

## Current capabilities

- Typed domain, subdomain, web-service, cloud-service, and repository observations
- Strict boolean `authorized_scope: true` server-side requirement
- Canonical hostname validation, including internationalized names, and domain-label scope enforcement before an asset is accepted
- Server-configured scope registry through `NIGHTWATCH_ALLOWED_SCOPES`, checked at startup
- Caller-supplied technology fingerprint normalization
- Deterministic findings for internet exposure, missing baseline security headers, legacy or unrecognized TLS versions, and public admin interfaces, each with a reason and the observed evidence
- Risk scores with a list of the contributions behind them, and low/medium/high classifications
- Current state per asset, newest-first observation history, and aggregate metrics over current assets
- Change intelligence for new, changed, and unchanged assets: technologies, security headers, TLS version, exposure, admin interface, and new or resolved findings
- Priority reporting for the asset with the highest current risk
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

### Hostnames and scope

- An asset is in scope when it equals the scope domain or ends with a dot followed by the scope domain. `evilexample.com` is not in `example.com`.
- Names are compared and returned in lowercase ASCII form without the trailing dot. Internationalized names are converted under IDNA 2008, so `bücher.example.com` becomes `xn--bcher-kva.example.com`. Names that IDNA 2008 does not allow, such as emoji names, are rejected.
- Underscores are accepted in asset names because DNS uses them, as in `_dmarc.example.com`. They are not accepted in a scope.
- IP addresses, single-label names such as `localhost`, wildcards, URLs, and names with a port are rejected.
- A public suffix such as `com`, `co.uk`, or `github.io` cannot be a scope. The check uses the copy of the [Public Suffix List](https://publicsuffix.org/) bundled with the installed `publicsuffixlist` package; nothing is downloaded at run time.

### Asset identity and current state

An asset is identified by its canonical hostname alone. The scope and the asset type are attributes: resubmitting the same hostname under another type or an overlapping scope updates the asset and is reported as a change, not counted as a second asset. Two repositories on the same hostname are therefore one asset.

The latest observation is the one the server accepted last. It fully replaces the previous state of that asset, so a field left out of the new observation takes its default value and is not carried over.

### TLS versions

Common spellings are recognized regardless of case and spacing, for example `TLSv1.2`, `TLS 1.2`, `tls1.2`, `TLS_1_2`, and `1.2`. `checks.tls_version` in the response states the outcome:

| Status | Meaning |
|---|---|
| `current` | TLS 1.2 or 1.3. |
| `legacy` | SSL 1.0–3.0 or TLS 1.0/1.1. Produces a finding. |
| `unrecognized` | Anything else, including lists and ranges. Produces a finding, because it cannot be treated as safe. |
| `not_reported` | No version was submitted. No finding, but not a pass either. |

## Deterministic risk model

| Finding ID | Applies to | Score contribution | Meaning |
|---|---|---:|---|
| `internet-exposed-service` | Every type | 20 | The caller reports that the asset is publicly reachable. |
| `missing-<header>` | Internet-exposed domain, subdomain, or web service | 10 each | One of `content-security-policy`, `strict-transport-security`, or `x-content-type-options` was not supplied in the observation. |
| `legacy-tls-version` | Every type | 20 | The observation reports SSL 1.0–3.0 or TLS 1.0/1.1. |
| `unrecognized-tls-version` | Every type | 10 | The observation reports a TLS version that could not be interpreted. |
| `public-admin-interface` | Every type | 30 | The caller reports an internet-exposed administrative interface. |

Cloud services and repositories are not checked for headers because the type does not imply that the asset serves web pages; submit such an asset as a web service if it does. `checks.security_headers` in the response says whether the headers were evaluated and why.

Each finding includes a `reason` and the `evidence` it was based on. `risk.contributions` lists the score of each finding, `risk.uncapped_score` is their sum, and `risk.cap_applied` says whether the cap of 100 lowered it. With the current table the highest possible sum is exactly 100, so the cap does not lower any score today.

Scores are classified as low (`0–39`), medium (`40–69`), or high (`70–100`). This is a review queue, not a vulnerability verdict.

The report's overall risk is the mean score of the current assets, rounded to a whole number. The priority asset is the one with the highest current score; a tie goes to the asset observed most recently.

## Change intelligence

Every accepted observation is compared with the previous state of the same asset. The `change` object contains:

| Field | Meaning |
|---|---|
| `status` | `new`, `changed`, or `unchanged`. A different `source` alone is not a change. |
| `is_new_asset` | Whether this is the first observation of the asset. |
| `previous_observation_id` | The observation it was compared with, or `null` for a new asset. |
| `added_technologies`, `removed_technologies` | Technology differences. For a new asset, everything is listed as added. |
| `added_security_headers`, `removed_security_headers` | Header differences, with the same rule for a new asset. |
| `field_changes` | Previous and current value of the scope, asset type, internet exposure, admin interface, and TLS version, only where they differ. Two spellings of one TLS version do not differ. |
| `new_finding_ids` | Findings that were not present before. |
| `resolved_finding_ids` | Earlier findings that the new observation shows to be fixed. |
| `unconfirmed_finding_ids` | Earlier findings that are gone without evidence of a fix, for example because the TLS version was left out or the asset type changed. |

## Intelligence flow

```text
Approved inventory / assessment / intelligence source
                         │
                         ▼
             Explicit scope authorization
                         │
                         ▼
                 Domain-label validation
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
| `GET` | `/api/assets` | Returns the current state of each asset (`assets`), the observation history (`items`, counted by `total`), and metrics over the current state (`summary`). |
| `GET` | `/api/reports/latest` | Returns overall risk and the highest-priority asset, based on the current state of each asset. |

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

The output includes normalized metadata, findings, risk, change intelligence, provenance, timestamp, and non-scanning safety markers. This example scores 40 (medium): 20 for exposure and 10 for each of the two missing headers.

### Read the inventory and report

```bash
curl "$NIGHTWATCH_URL/api/assets"
curl "$NIGHTWATCH_URL/api/reports/latest"
```

### Error responses

| Status | Cause |
|---|---|
| `403` | `authorized_scope` is not `true`, or the scope is not registered on the server. |
| `422` | A field or hostname is invalid, or the asset is outside the declared scope. |
| `503` | The server's own scope configuration is invalid. Normally the service refuses to start instead. |
| `507` | The inventory is full and the observation is for a new asset. |

## State behavior

State is kept in the memory of one process, within two separate limits:

- The current state of at most 2,000 assets. It is never evicted. When the limit is reached, an observation for a new asset is refused with status `507`, while known assets can still be updated. Restarting the service is the only way to empty the inventory.
- A history of the most recent 500 observations across all assets. Older ones are dropped and counted in `summary.observations_dropped`. Dropping history does not affect the current state or change detection.

Concurrent submissions are applied one at a time, and each read returns a consistent snapshot. Everything resets when the service restarts, and several worker processes would each hold their own inventory, so run a single worker. The API is unauthenticated and should be operated only in a controlled environment. Production deployment requires a durable repository, migrations, retention controls, authentication, tenant isolation, and an immutable audit trail.

`NIGHTWATCH_ALLOWED_SCOPES` is a comma-separated server-side registry of root domains the API will accept. It defaults to the reserved demonstration scope `example.com`; deployments must explicitly configure their approved organizational scopes. The service refuses to start, and names the problem, if any entry is not a valid scope or if the variable is set but empty.

The response safety fields describe the NIGHTWATCH code path taken for that record; they are not independent network-monitoring or audit evidence.

## Run and verify

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --group dev
uv run uvicorn nightwatch_api.main:app
```

The service listens on `http://127.0.0.1:8000` by default, so set `NIGHTWATCH_URL` to that address to try the examples locally.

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
│   ├── main.py       # API contracts, endpoints, and reports
│   ├── hostnames.py  # Hostname and scope validation
│   ├── findings.py   # Applicability checks, findings, and scoring
│   ├── changes.py    # Comparison with the previous observation
│   ├── inventory.py  # Current state and bounded history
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
