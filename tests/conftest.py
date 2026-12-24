import pytest
from fastapi.testclient import TestClient

from nightwatch_api import main

SECURE_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
]


@pytest.fixture(autouse=True)
def empty_inventory(monkeypatch):
    monkeypatch.delenv("NIGHTWATCH_ALLOWED_SCOPES", raising=False)
    main.assets.clear()
    yield
    main.assets.clear()


@pytest.fixture
def client():
    return TestClient(main.app)


@pytest.fixture
def submit(client):
    def _submit(expected_status=201, **overrides):
        observation = {
            "scope_domain": "example.com",
            "asset": "api.example.com",
            "asset_type": "web_service",
            "authorized_scope": True,
            "source": "approved-inventory",
            "internet_exposed": True,
            "security_headers": SECURE_HEADERS,
            "tls_version": "TLSv1.3",
            **overrides,
        }
        response = client.post("/api/assets", json=observation)
        assert response.status_code == expected_status, response.text
        return response.json()

    return _submit


@pytest.fixture
def finding_ids():
    return lambda record: {finding["id"] for finding in record["findings"]}
