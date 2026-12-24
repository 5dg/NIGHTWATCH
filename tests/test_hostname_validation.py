import socket

import pytest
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


@pytest.mark.parametrize(
    ("submitted", "canonical"),
    [
        ("example.com", "example.com"),
        ("API.Example.com", "api.example.com"),
        ("api.example.com.", "api.example.com"),
        ("_dmarc.example.com", "_dmarc.example.com"),
        ("selector._domainkey.example.com", "selector._domainkey.example.com"),
        ("build_host.example.com", "build_host.example.com"),
        ("r3---sn-abc.example.com", "r3---sn-abc.example.com"),
        ("bücher.example.com", "xn--bcher-kva.example.com"),
        ("XN--BCHER-KVA.example.com", "xn--bcher-kva.example.com"),
        ("straße.example.com", "xn--strae-oqa.example.com"),
        ("api。example.com", "api.example.com"),
    ],
)
def test_real_dns_names_are_accepted_in_canonical_form(submit, submitted, canonical):
    assert submit(asset=submitted)["asset"] == canonical


@pytest.mark.parametrize(
    "submitted",
    [
        "evilexample.com",
        "example.com.evil.invalid",
        "example.org",
        "exаmple.com",
        "evil_example.com",
    ],
)
def test_names_outside_the_scope_are_rejected(submit, submitted):
    rejected = submit(expected_status=422, asset=submitted)

    assert rejected["detail"] == "Asset is outside the declared scope domain."


@pytest.mark.parametrize(
    "submitted",
    [
        "localhost",
        "192.0.2.10",
        "2001:db8::1",
        "[2001:db8::1]",
        "api.example.com..",
        ".example.com",
        "api..example.com",
        "-api.example.com",
        "api-.example.com",
        "*.example.com",
        "api.example.com:443",
        "user@api.example.com",
        "api.example.com/path",
        "a b.example.com",
        "api\n.example.com",
        "xn--a.example.com",
        "℀.example.com",
        f"{'a' * 64}.example.com",
        ".".join(["a" * 60] * 4 + ["example.com"]),
    ],
)
def test_malformed_names_are_rejected_with_a_reason(submit, submitted):
    rejected = submit(expected_status=422, asset=submitted)

    if isinstance(rejected["detail"], str):
        assert rejected["detail"].startswith("Invalid hostname")


@pytest.mark.parametrize("scope", ["com", "co.uk", "github.io"])
def test_public_suffix_is_never_a_scope(submit, scope):
    rejected = submit(expected_status=422, scope_domain=scope, asset=f"victim.{scope}")

    assert "public suffix" in rejected["detail"]


def test_submitting_an_observation_resolves_no_names(submit, monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("network access attempted")

    for function in ("getaddrinfo", "gethostbyname", "create_connection"):
        monkeypatch.setattr(socket, function, refuse)

    submit(asset="api.example.com")
