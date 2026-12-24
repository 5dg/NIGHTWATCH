from fastapi.testclient import TestClient

from nightwatch_api.main import assets, app


def test_repeated_observation_records_exposure_changes():
    assets.clear()
    client = TestClient(app)
    base = {
        "scope_domain": "example.com",
        "asset": "api.example.com",
        "asset_type": "subdomain",
        "authorized_scope": True,
        "source": "approved-inventory",
        "technologies": ["nginx"],
        "security_headers": [
            "content-security-policy",
            "strict-transport-security",
            "x-content-type-options",
        ],
    }
    first = client.post("/api/assets", json=base).json()

    updated = client.post(
        "/api/assets",
        json={**base, "technologies": ["nginx", "FastAPI"], "admin_interface": True},
    ).json()

    assert updated["change"] == {
        "is_new_asset": False,
        "status": "changed",
        "previous_observation_id": first["id"],
        "added_technologies": ["fastapi"],
        "removed_technologies": [],
        "added_security_headers": [],
        "removed_security_headers": [],
        "new_finding_ids": ["public-admin-interface"],
        "resolved_finding_ids": [],
        "unconfirmed_finding_ids": [],
        "field_changes": {"admin_interface": {"previous": False, "current": True}},
    }
