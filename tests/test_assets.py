from fastapi.testclient import TestClient

from nightwatch_api.main import app


def test_authorized_asset_observation_is_scoped_scored_and_explainable():
    response = TestClient(app).post(
        "/api/assets",
        json={
            "scope_domain": "example.com",
            "asset": "api.example.com",
            "asset_type": "subdomain",
            "authorized_scope": True,
            "source": "approved-inventory",
            "internet_exposed": True,
            "technologies": ["nginx", "FastAPI"],
            "security_headers": ["strict-transport-security"],
            "tls_version": "TLSv1.2",
            "admin_interface": False,
        },
    )

    assert response.status_code == 201
    asset = response.json()
    assert asset["asset"] == "api.example.com"
    assert asset["scope_validated"] is True
    assert asset["risk"]["score"] == 40
    assert asset["risk"]["classification"] == "medium"
    assert {finding["id"] for finding in asset["findings"]} == {
        "internet-exposed-service",
        "missing-content-security-policy",
        "missing-x-content-type-options",
    }
    assert asset["safety"] == {
        "submitted_observation_only": True,
        "active_scanning_performed": False,
        "network_activity_performed": False,
    }
