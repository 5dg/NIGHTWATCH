from fastapi.testclient import TestClient

from nightwatch_api.main import assets, app


def test_inventory_and_report_summarize_submitted_attack_surface():
    assets.clear()
    client = TestClient(app)
    client.post(
        "/api/assets",
        json={
            "scope_domain": "example.com",
            "asset": "admin.example.com",
            "asset_type": "web_service",
            "authorized_scope": True,
            "source": "approved-inventory",
            "internet_exposed": True,
            "security_headers": [],
            "tls_version": "TLSv1.0",
            "admin_interface": True,
        },
    )

    inventory = client.get("/api/assets")
    report = client.get("/api/reports/latest")

    assert inventory.status_code == 200
    assert inventory.json()["total"] == 1
    assert report.status_code == 200
    assert report.json()["overall_risk"]["classification"] == "high"
    assert report.json()["priority_asset"]["asset"] == "admin.example.com"
    assert report.json()["safety"]["active_scanning_performed"] is False
