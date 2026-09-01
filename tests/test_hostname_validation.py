from fastapi.testclient import TestClient

from nightwatch_api.main import app


def test_scope_validation_rejects_urls_fragments_and_public_suffixes():
    client = TestClient(app)
    base = {
        "asset_type": "subdomain",
        "authorized_scope": True,
        "source": "approved-inventory",
    }

    for scope, asset in [
        ("example.com", "evil.invalid?x=.example.com"),
        ("example.com", "evil.invalid#x.example.com"),
        ("com", "unrelated.com"),
    ]:
        response = client.post(
            "/api/assets",
            json={**base, "scope_domain": scope, "asset": asset},
        )
        assert response.status_code == 422
