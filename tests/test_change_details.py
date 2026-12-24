from conftest import SECURE_HEADERS


def test_new_changed_and_unchanged_assets_are_distinguishable(submit):
    first = submit()
    repeated = submit(tls_version="TLS 1.3", source="another-source")
    changed = submit(tls_version="TLS 1.2")

    assert first["change"]["status"] == "new"
    assert first["change"]["is_new_asset"] is True
    assert first["change"]["previous_observation_id"] is None
    assert first["change"]["field_changes"] == {}
    assert repeated["change"]["status"] == "unchanged"
    assert repeated["change"]["previous_observation_id"] == first["id"]
    assert changed["change"]["status"] == "changed"
    assert changed["change"]["field_changes"] == {
        "tls_version": {"previous": "TLS 1.3", "current": "TLS 1.2"}
    }


def test_fixes_are_reported_as_resolved(submit):
    submit(security_headers=["content-security-policy", "x-old"], tls_version="TLSv1.0", admin_interface=True)

    change = submit()["change"]

    assert change["resolved_finding_ids"] == [
        "legacy-tls-version",
        "missing-strict-transport-security",
        "missing-x-content-type-options",
        "public-admin-interface",
    ]
    assert change["new_finding_ids"] == []
    assert change["unconfirmed_finding_ids"] == []
    assert change["added_security_headers"] == ["strict-transport-security", "x-content-type-options"]
    assert change["removed_security_headers"] == ["x-old"]
    assert change["field_changes"] == {
        "admin_interface": {"previous": True, "current": False},
        "tls_version": {"previous": "TLSv1.0", "current": "TLSv1.3"},
    }


def test_taking_an_asset_off_the_internet_resolves_exposure_findings(submit):
    submit(security_headers=[], admin_interface=True)

    change = submit(security_headers=[], admin_interface=True, internet_exposed=False)["change"]

    assert change["field_changes"] == {"internet_exposed": {"previous": True, "current": False}}
    assert set(change["resolved_finding_ids"]) == {
        "internet-exposed-service",
        "public-admin-interface",
        *(f"missing-{header}" for header in SECURE_HEADERS),
    }


def test_omitted_tls_version_does_not_claim_the_legacy_finding_is_fixed(submit):
    submit(tls_version="TLSv1.0")

    change = submit(tls_version=None)["change"]

    assert change["resolved_finding_ids"] == []
    assert change["unconfirmed_finding_ids"] == ["legacy-tls-version"]


def test_unreadable_tls_version_does_not_claim_the_legacy_finding_is_fixed(submit):
    submit(tls_version="TLSv1.0")

    change = submit(tls_version="unknown")["change"]

    assert change["resolved_finding_ids"] == []
    assert change["unconfirmed_finding_ids"] == ["legacy-tls-version"]
    assert change["new_finding_ids"] == ["unrecognized-tls-version"]


def test_reclassifying_an_asset_does_not_claim_missing_headers_are_fixed(submit):
    submit(security_headers=["content-security-policy"])

    change = submit(asset_type="repository", security_headers=[])["change"]

    assert change["field_changes"] == {
        "asset_type": {"previous": "web_service", "current": "repository"}
    }
    assert change["resolved_finding_ids"] == []
    assert change["unconfirmed_finding_ids"] == [
        "missing-strict-transport-security",
        "missing-x-content-type-options",
    ]
