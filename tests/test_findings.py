import pytest
from conftest import SECURE_HEADERS

MISSING_HEADER_IDS = {f"missing-{header}" for header in SECURE_HEADERS}


@pytest.mark.parametrize("asset_type", ["domain", "subdomain", "web_service"])
def test_exposed_web_assets_are_checked_for_headers(submit, finding_ids, asset_type):
    record = submit(asset_type=asset_type, security_headers=[])

    assert finding_ids(record) == MISSING_HEADER_IDS | {"internet-exposed-service"}
    assert record["checks"]["security_headers"]["status"] == "evaluated"


@pytest.mark.parametrize(
    "overrides",
    [
        {"asset_type": "cloud_service"},
        {"asset_type": "repository"},
        {"asset_type": "web_service", "internet_exposed": False},
        {"asset_type": "domain", "internet_exposed": False},
    ],
)
def test_headers_are_not_expected_where_they_do_not_apply(submit, finding_ids, overrides):
    record = submit(security_headers=[], **overrides)

    assert not finding_ids(record) & MISSING_HEADER_IDS
    assert record["checks"]["security_headers"]["status"] == "not_applicable"
    assert record["checks"]["security_headers"]["reason"]


@pytest.mark.parametrize("admin_interface", [True, False])
def test_admin_interface_is_returned(submit, admin_interface):
    assert submit(admin_interface=admin_interface)["admin_interface"] is admin_interface


def test_every_finding_carries_its_reason_and_evidence(submit):
    record = submit(security_headers=["content-security-policy"], tls_version="tls 1.0", admin_interface=True)

    evidence = {finding["id"]: finding["evidence"] for finding in record["findings"]}
    assert all(finding["reason"] for finding in record["findings"])
    assert evidence == {
        "internet-exposed-service": {"internet_exposed": True},
        "missing-strict-transport-security": {
            "missing_header": "strict-transport-security",
            "observed_security_headers": ["content-security-policy"],
        },
        "missing-x-content-type-options": {
            "missing_header": "x-content-type-options",
            "observed_security_headers": ["content-security-policy"],
        },
        "public-admin-interface": {"admin_interface": True, "internet_exposed": True},
        "legacy-tls-version": {"tls_version": "tls 1.0", "normalized_version": "TLS 1.0"},
    }


def test_contributions_add_up_to_the_score(submit):
    risk = submit(security_headers=[], tls_version="TLSv1", admin_interface=True)["risk"]

    assert sum(contribution["score"] for contribution in risk["contributions"]) == risk["uncapped_score"]
    assert risk["score"] == 100
    assert risk["maximum_score"] == 100
    assert risk["cap_applied"] is False


def test_cap_is_explained_when_contributions_exceed_it():
    from nightwatch_api.findings import assess_risk

    risk = assess_risk([{"id": "first", "score": 80}, {"id": "second", "score": 45}])

    assert risk == {
        "score": 100,
        "classification": "high",
        "uncapped_score": 125,
        "maximum_score": 100,
        "cap_applied": True,
        "contributions": [
            {"finding_id": "first", "score": 80},
            {"finding_id": "second", "score": 45},
        ],
    }


@pytest.mark.parametrize(
    ("score", "classification"),
    [(0, "low"), (39, "low"), (40, "medium"), (69, "medium"), (70, "high"), (100, "high")],
)
def test_classification_boundaries(score, classification):
    from nightwatch_api.findings import classify

    assert classify(score) == classification
