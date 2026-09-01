from fastapi.testclient import TestClient

from nightwatch_api.main import app


def test_health_declares_submitted_observation_only_mode():
    response = TestClient(app).get("/api/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "operational",
        "service": "nightwatch",
        "collection_mode": "submitted_observations_only",
        "active_scanning_enabled": False,
        "network_activity_performed": False,
    }
