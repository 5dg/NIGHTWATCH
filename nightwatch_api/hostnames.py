import re
from ipaddress import ip_address

import idna
from publicsuffixlist import PublicSuffixList

DEMONSTRATION_SCOPE = "example.com"
HOST_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
PUBLIC_SUFFIXES = PublicSuffixList()


class InvalidHostname(ValueError):
    pass


class ScopeConfigurationError(RuntimeError):
    pass


def is_ip_address(value: str) -> bool:
    try:
        ip_address(value.strip("[]"))
    except ValueError:
        return False
    return True


def canonical_label(label: str) -> str:
    if not label:
        raise InvalidHostname("it contains an empty label.")
    try:
        if not label.isascii():
            return idna.alabel(label).decode("ascii")
        if label.startswith("xn--"):
            idna.ulabel(label)
    except UnicodeError:
        raise InvalidHostname("it contains an invalid internationalized label.") from None
    if not HOST_LABEL.fullmatch(label):
        raise InvalidHostname(
            "labels must be 1-63 letters, digits, hyphens or underscores and cannot start or end with a hyphen."
        )
    return label


def canonical_hostname(value: str) -> str:
    try:
        hostname = idna.uts46_remap(value.strip(), std3_rules=False, transitional=False)
    except UnicodeError:
        raise InvalidHostname("it contains characters that are not allowed in a DNS name.") from None
    hostname = hostname.removesuffix(".")
    if is_ip_address(hostname):
        raise InvalidHostname("an IP address was given; use the DNS name.")
    labels = [canonical_label(label) for label in hostname.split(".")]
    if len(labels) < 2:
        raise InvalidHostname(
            "a single label, such as a short host name or a public suffix, is not a fully qualified name."
        )
    if not labels[-1][0].isalpha():
        raise InvalidHostname("the last label must start with a letter.")
    hostname = ".".join(labels)
    if len(hostname) > 253:
        raise InvalidHostname("it is longer than 253 characters.")
    return hostname


def canonical_scope(value: str) -> str:
    scope = canonical_hostname(value)
    if "_" in scope:
        raise InvalidHostname("a scope cannot contain an underscore.")
    if PUBLIC_SUFFIXES.is_public(scope):
        raise InvalidHostname("it is a public suffix shared by unrelated organizations.")
    return scope


def is_in_scope(hostname: str, scope: str) -> bool:
    return hostname == scope or hostname.endswith(f".{scope}")


def parse_allowed_scopes(value: str | None) -> frozenset[str]:
    if value is None:
        return frozenset({DEMONSTRATION_SCOPE})
    entries = [entry.strip() for entry in value.split(",") if entry.strip()]
    if not entries:
        raise ScopeConfigurationError(
            "NIGHTWATCH_ALLOWED_SCOPES is set but empty. List at least one root domain, "
            f"or unset it to use the demonstration scope {DEMONSTRATION_SCOPE}."
        )
    scopes = set()
    problems = []
    for entry in entries:
        try:
            scopes.add(canonical_scope(entry))
        except InvalidHostname as error:
            problems.append(f"{entry!r}: {error}")
    if problems:
        raise ScopeConfigurationError(f"NIGHTWATCH_ALLOWED_SCOPES has invalid entries. {' '.join(problems)}")
    return frozenset(scopes)
