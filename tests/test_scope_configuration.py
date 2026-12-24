import pytest
from fastapi.testclient import TestClient

from nightwatch_api.main import app


@pytest.mark.parametrize(
    ("value", "named_in_error"),
    [
        ("example.com,not a host", "not a host"),
        ("https://example.com", "https://example.com"),
        ("*.example.com", "*.example.com"),
        ("example.com,com", "public suffix"),
        ("co.uk", "public suffix"),
        ("github.io", "public suffix"),
        ("公司.cn", "public suffix"),
        ("10.0.0.1", "IP address"),
        ("intranet", "'intranet'"),
        ("_dmarc.example.com", "underscore"),
        ("", "empty"),
        (" , ", "empty"),
    ],
)
def test_startup_fails_and_names_the_bad_scope(monkeypatch, value, named_in_error):
    monkeypatch.setenv("NIGHTWATCH_ALLOWED_SCOPES", value)

    with pytest.raises(RuntimeError, match="NIGHTWATCH_ALLOWED_SCOPES") as error:
        with TestClient(app):
            pass

    assert named_in_error in str(error.value)


def test_bad_configuration_is_never_blamed_on_the_caller(monkeypatch, submit):
    monkeypatch.setenv("NIGHTWATCH_ALLOWED_SCOPES", "example.com,not a host")

    assert "NIGHTWATCH_ALLOWED_SCOPES" in submit(expected_status=503)["detail"]


def test_startup_accepts_several_scopes(monkeypatch, submit):
    monkeypatch.setenv("NIGHTWATCH_ALLOWED_SCOPES", " Example.org. , bücher.example, example.co.uk,")

    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200

    submit(scope_domain="example.org", asset="www.example.org")
    submit(scope_domain="xn--bcher-kva.example", asset="www.bücher.example")
    submit(scope_domain="example.co.uk", asset="www.example.co.uk")
    submit(expected_status=403, scope_domain="example.com", asset="www.example.com")


def test_unset_configuration_allows_only_the_demonstration_scope(submit):
    submit(asset="example.com", asset_type="domain")
    submit(expected_status=403, scope_domain="example.org", asset="example.org")
