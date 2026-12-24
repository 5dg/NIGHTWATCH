COMPARED_FIELDS = ("scope_domain", "asset_type", "internet_exposed", "admin_interface", "tls_version")


def comparable_value(observation: dict, field: str) -> object:
    if field != "tls_version":
        return observation[field]
    submitted = (observation["tls_version"] or "").strip().lower()
    return observation["checks"]["tls_version"]["normalized_version"] or submitted


def is_confirmed_fixed(finding_id: str, observation: dict) -> bool:
    tls_status = observation["checks"]["tls_version"]["status"]
    if finding_id == "legacy-tls-version":
        return tls_status == "current"
    if finding_id == "unrecognized-tls-version":
        return tls_status in {"current", "legacy"}
    if finding_id.startswith("missing-"):
        header = finding_id.removeprefix("missing-")
        return header in observation["security_headers"] or not observation["internet_exposed"]
    return True


def describe_change(previous: dict | None, observation: dict) -> dict:
    def previous_values(field: str) -> set[str]:
        return set(previous[field]) if previous else set()

    technologies = set(observation["technologies"])
    headers = set(observation["security_headers"])
    finding_ids = {finding["id"] for finding in observation["findings"]}
    previous_finding_ids = {finding["id"] for finding in previous["findings"]} if previous else set()
    absent_finding_ids = previous_finding_ids - finding_ids
    resolved_finding_ids = {
        finding_id for finding_id in absent_finding_ids if is_confirmed_fixed(finding_id, observation)
    }
    details = {
        "added_technologies": sorted(technologies - previous_values("technologies")),
        "removed_technologies": sorted(previous_values("technologies") - technologies),
        "added_security_headers": sorted(headers - previous_values("security_headers")),
        "removed_security_headers": sorted(previous_values("security_headers") - headers),
        "new_finding_ids": sorted(finding_ids - previous_finding_ids),
        "resolved_finding_ids": sorted(resolved_finding_ids),
        "unconfirmed_finding_ids": sorted(absent_finding_ids - resolved_finding_ids),
        "field_changes": {
            field: {"previous": previous[field], "current": observation[field]}
            for field in COMPARED_FIELDS
            if previous and comparable_value(previous, field) != comparable_value(observation, field)
        },
    }
    status = "new" if previous is None else "changed" if any(details.values()) else "unchanged"
    return {
        "is_new_asset": previous is None,
        "status": status,
        "previous_observation_id": previous["id"] if previous else None,
        **details,
    }
