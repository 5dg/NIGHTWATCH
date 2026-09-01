from fastapi.testclient import TestClient

from nightwatch_api.main import app


BASE_OBSERVATION = {
    "scope_domain": "example.com",
    "asset": "api.example.com",
    "asset_type": "subdomain",
    "source": "approved-inventory",
}


def test_asset_submission_requires_explicit_scope_authorization():
    response = TestClient(app).post("/api/assets", json=BASE_OBSERVATION)

    assert response.status_code == 403
    assert response.json()["detail"] == "Explicit scope authorization is required."


def test_asset_outside_declared_scope_is_rejected():
    response = TestClient(app).post(
        "/api/assets",
        json={**BASE_OBSERVATION, "asset": "outside.invalid", "authorized_scope": True},
    )

    assert response.status_code == 422
    assert response.json()["detail"] == "Asset is outside the declared scope domain."
