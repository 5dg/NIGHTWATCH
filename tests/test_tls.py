import pytest


@pytest.mark.parametrize(
    ("submitted", "normalized"),
    [
        ("SSLv2", "SSL 2.0"),
        ("SSLv3", "SSL 3.0"),
        ("ssl 3.0", "SSL 3.0"),
        ("TLSv1", "TLS 1.0"),
        ("TLS1", "TLS 1.0"),
        ("TLS 1.0", "TLS 1.0"),
        ("TLS1.0", "TLS 1.0"),
        ("tlsv1.0", "TLS 1.0"),
        ("1.0", "TLS 1.0"),
        ("v1.1", "TLS 1.1"),
        ("  TLS   v1.1 ", "TLS 1.1"),
        ("TLS-1.1", "TLS 1.1"),
        ("TLSv1_1", "TLS 1.1"),
        ("TLS11", "TLS 1.1"),
        ("TLS version 1.0", "TLS 1.0"),
        ("ＴＬＳ１．０", "TLS 1.0"),
    ],
)
def test_legacy_versions_are_found_however_they_are_spelled(submit, finding_ids, submitted, normalized):
    record = submit(tls_version=submitted)

    assert finding_ids(record) == {"internet-exposed-service", "legacy-tls-version"}
    assert record["risk"]["score"] == 40
    assert record["tls_version"] == submitted
    assert record["checks"]["tls_version"] == {"status": "legacy", "normalized_version": normalized}


@pytest.mark.parametrize("submitted", ["TLSv1.2", "TLS 1.2", "tls1.3", "1.3", "TLS_1_2", "TLS13"])
def test_current_versions_raise_no_tls_finding(submit, finding_ids, submitted):
    record = submit(tls_version=submitted)

    assert finding_ids(record) == {"internet-exposed-service"}
    assert record["checks"]["tls_version"]["status"] == "current"


@pytest.mark.parametrize(
    "submitted",
    ["unknown", "none", "TLS", "TLS 1.4", "TLS 2.0", "SSLv23", "12", "TLS 1.0, TLS 1.2", "TLS 1.2+", "TLS 1-2", "0x0301", "-"],
)
def test_unrecognized_versions_are_flagged_for_review(submit, finding_ids, submitted):
    record = submit(tls_version=submitted)

    assert finding_ids(record) == {"internet-exposed-service", "unrecognized-tls-version"}
    assert record["risk"]["score"] == 30
    assert record["checks"]["tls_version"] == {"status": "unrecognized", "normalized_version": None}


@pytest.mark.parametrize("submitted", [None, "", "   "])
def test_missing_version_is_stated_instead_of_reported_as_current(submit, submitted):
    record = submit(tls_version=submitted)

    assert record["checks"]["tls_version"] == {"status": "not_reported", "normalized_version": None}
