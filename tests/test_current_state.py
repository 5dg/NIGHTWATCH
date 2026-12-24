import pytest

from nightwatch_api import main


def submit_vulnerable(submit, **overrides):
    return submit(security_headers=[], tls_version="TLSv1.0", admin_interface=True, **overrides)


def test_report_uses_only_the_latest_observation_of_each_asset(submit, client):
    for _ in range(4):
        submit_vulnerable(submit, asset="admin.example.com")
    submit(asset="www.example.com", tls_version="TLS 1.1")
    fixed = submit(asset="admin.example.com", internet_exposed=False)

    report = client.get("/api/reports/latest").json()

    assert report["assets_observed"] == 2
    assert report["overall_risk"]["score"] == 20
    assert report["overall_risk"]["classification"] == "low"
    assert report["priority_asset"]["asset"] == "www.example.com"
    assert fixed["risk"]["score"] == 0


def test_inventory_separates_current_assets_from_history(submit, client):
    first = submit_vulnerable(submit)
    second = submit(internet_exposed=False)

    inventory = client.get("/api/assets").json()

    assert [item["id"] for item in inventory["items"]] == [second["id"], first["id"]]
    assert inventory["total"] == 2
    assert inventory["assets"] == [second]
    assert inventory["summary"]["assets_observed"] == 1
    assert inventory["summary"]["high_risk"] == 0
    assert inventory["summary"]["internet_exposed"] == 0


@pytest.mark.parametrize(
    "overrides",
    [
        {"asset": "API.Example.COM."},
        {"asset_type": "subdomain"},
        {"scope_domain": "api.example.com"},
    ],
)
def test_hostname_alone_identifies_an_asset(submit, client, monkeypatch, overrides):
    monkeypatch.setenv("NIGHTWATCH_ALLOWED_SCOPES", "example.com,api.example.com")
    submit()

    assert submit(**overrides)["change"]["is_new_asset"] is False
    assert client.get("/api/reports/latest").json()["assets_observed"] == 1


def test_priority_tie_goes_to_the_most_recently_observed_asset(submit, client):
    submit(asset="a.example.com")
    submit(asset="b.example.com")
    submit(asset="a.example.com")

    assert client.get("/api/reports/latest").json()["priority_asset"]["asset"] == "a.example.com"


def test_empty_inventory_report(client):
    report = client.get("/api/reports/latest").json()

    assert report["assets_observed"] == 0
    assert report["overall_risk"]["score"] == 0
    assert report["priority_asset"] is None


def test_chatty_asset_cannot_displace_a_quiet_one(submit, client):
    quiet = submit(asset="quiet.example.com", tls_version="TLSv1.0")
    for _ in range(main.MAX_HISTORY + 5):
        submit(asset="chatty.example.com")

    inventory = client.get("/api/assets").json()

    assert inventory["total"] == len(inventory["items"]) == main.MAX_HISTORY
    assert quiet in inventory["assets"]
    assert inventory["summary"]["observations_dropped"] == 6
    assert client.get("/api/reports/latest").json()["priority_asset"] == quiet
    assert submit(asset="quiet.example.com")["change"]["resolved_finding_ids"] == ["legacy-tls-version"]


def test_full_inventory_refuses_new_assets_and_keeps_known_ones(submit, client, monkeypatch):
    monkeypatch.setattr(main, "assets", main.Inventory(max_assets=2, max_history=3))
    submit(asset="a.example.com")
    submit(asset="b.example.com")

    rejected = submit(expected_status=507, asset="c.example.com")
    updated = submit(asset="a.example.com", tls_version="TLS 1.0")

    assert "2 assets" in rejected["detail"]
    assert updated["change"]["is_new_asset"] is False
    inventory = client.get("/api/assets").json()
    assert {item["asset"] for item in inventory["assets"]} == {"a.example.com", "b.example.com"}
    assert inventory["total"] == 3
