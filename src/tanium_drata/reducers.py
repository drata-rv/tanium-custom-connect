import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

from tanium_drata.config import FindingConfig
from tanium_drata.errors import MappingError
from tanium_drata.groups import Groups, match_groups
from tanium_drata.markers import usable_text
from tanium_drata.models import (
    ApplicationEntry,
    ComplyEvidence,
    CountEntry,
    GroupEntry,
    SeriousFindingEntry,
    SoftwareEvidence,
    StandardEntry,
    VulnEvidence,
)

SEVERITIES = ("critical", "high", "medium", "low")
SERIOUS = SEVERITIES[:2]


@dataclass(frozen=True)
class FindingsEvidence:
    comply: ComplyEvidence | None
    vulnerabilities: VulnEvidence | None


def parse_timestamp(text: str, label: str) -> datetime:
    try:
        moment = datetime.fromisoformat(text.strip())
    except ValueError as exc:
        raise MappingError(f"{label}: unrecognized date {text!r}; run the probe") from exc
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def latest(values: list[str], label: str) -> str | None:
    return max(values, key=lambda text: (parse_timestamp(text, label), text)) if values else None


def earliest(values: list[str], label: str) -> str | None:
    return min(values, key=lambda text: (parse_timestamp(text, label), text)) if values else None


def parse_count(values: list[str] | None) -> int | None:
    if values is None or len(values) != 1:
        return None
    text = values[0].strip()
    return int(text) if re.fullmatch(r"[0-9]+", text) else None


def parse_flag(values: list[str] | None) -> bool | None:
    if values is None or len(values) != 1:
        return None
    text = values[0].strip().casefold()
    return {"true": True, "false": False}.get(text)


def reduce_software(node: Mapping[str, Any], groups: Groups | None) -> SoftwareEvidence | None:
    raw = node.get("installedApplications")
    if raw is None:
        return None
    applications = sorted(
        (_application(item, node) for item in _rows(raw, "installedApplications")),
        key=lambda app: (app["name"], app["version"] or ""),
    )
    matched = None
    if groups is not None:
        texts = [_display(app) for app in applications]
        matched = match_groups(groups, examined=texts, flagged=texts)
    return SoftwareEvidence(applications, len(applications), matched)


def reduce_findings(
    node: Mapping[str, Any],
    config: FindingConfig,
    modules: frozenset[str],
    rule_groups: Groups | None,
) -> FindingsEvidence | None:
    container = node.get("compliance")
    if container is None:
        return None
    if not isinstance(container, Mapping):
        raise MappingError("compliance: expected an object")
    fields = config.fields
    comply = vulnerabilities = None
    if "comply" in modules and container.get("complianceFindings") is not None:
        rows = _rows(container["complianceFindings"], "complianceFindings")
        scan = _cell(container, fields["endpointComplianceScan"])
        comply = _comply(rows, config, rule_groups, scan)
    if "vulnerabilities" in modules and container.get("cveFindings") is not None:
        rows = _rows(container["cveFindings"], "cveFindings")
        scan = _cell(container, fields["endpointVulnerabilityScan"])
        vulnerabilities = _vulnerabilities(rows, config, scan)
    return FindingsEvidence(comply, vulnerabilities)


def _comply(
    rows: list[Mapping[str, Any]],
    config: FindingConfig,
    rule_groups: Groups | None,
    endpoint_scan: str | None,
) -> ComplyEvidence | None:
    f = config.fields
    if not rows and endpoint_scan is None:
        return None
    failed = [row for row in rows if _same(_cell(row, f["state"]), config.fail_state)]
    rule_ids = _distinct(_cell(row, f["ruleId"]) for row in rows)
    failed_ids = _distinct(_cell(row, f["ruleId"]) for row in failed)
    scans = _present_dates(rows, f["complianceScanDate"], "complianceFindings scan date")
    categories = f["category"]
    return ComplyEvidence(
        comply_standards=_standards(rows, config),
        comply_last_scan=latest(
            [*scans, *([endpoint_scan] if endpoint_scan else [])], "comply scan"
        ),
        comply_finding_count=len(rows),
        comply_fail_count=len(failed),
        comply_error_count=_error_count(rows, config),
        comply_failed_rule_ids=failed_ids,
        comply_rule_groups=_rule_groups(rule_groups, rule_ids, failed_ids),
        comply_state_counts=_counts(_cell(row, f["state"]) for row in rows),
        comply_category_counts=_counts(_cell(row, categories) for row in rows)
        if categories
        else None,
    )


def _vulnerabilities(
    rows: list[Mapping[str, Any]], config: FindingConfig, endpoint_scan: str | None
) -> VulnEvidence:
    f = config.fields
    buckets: dict[str, list[Mapping[str, Any]]] = {name: [] for name in (*SEVERITIES, "other")}
    for row in rows:
        buckets[_bucket(_cell(row, f["severity"]))].append(row)
    scans = _present_dates(rows, f["cveScanDate"], "cveFindings scan date")
    return VulnEvidence(
        vuln_last_scan=latest(
            [*scans, *([endpoint_scan] if endpoint_scan else [])], "vulnerability scan"
        ),
        vuln_finding_count=len(rows),
        vuln_critical_count=len(buckets["critical"]),
        vuln_high_count=len(buckets["high"]),
        vuln_medium_count=len(buckets["medium"]),
        vuln_low_count=len(buckets["low"]),
        vuln_other_count=len(buckets["other"]),
        vuln_oldest_critical_first_found=_oldest(buckets["critical"], f["cveFirstFound"]),
        vuln_oldest_high_first_found=_oldest(buckets["high"], f["cveFirstFound"]),
        vuln_oldest_medium_first_found=_oldest(buckets["medium"], f["cveFirstFound"]),
        vuln_oldest_low_first_found=_oldest(buckets["low"], f["cveFirstFound"]),
        vuln_critical_high_findings=_serious(buckets, config),
        vuln_severity_counts=_counts(_cell(row, f["severity"]) for row in rows),
    )


def _bucket(severity: str | None) -> str:
    name = (severity or "").strip().casefold()
    return name if name in SEVERITIES else "other"


def _oldest(rows: list[Mapping[str, Any]], key: str | None) -> str | None:
    dates = _present_dates(rows, key, "cveFindings first found date")
    return (
        earliest(dates, "cveFindings first found date")
        if rows and len(dates) == len(rows)
        else None
    )


def _serious(
    buckets: Mapping[str, list[Mapping[str, Any]]], config: FindingConfig
) -> list[SeriousFindingEntry]:
    f = config.fields
    found = {
        (rank, _cell(row, f["cveId"]) or "", _first_found(row, f["cveFirstFound"]) or "")
        for rank, name in enumerate(SERIOUS)
        for row in buckets[name]
    }
    entries: list[SeriousFindingEntry] = []
    for rank, cve_id, first_found in sorted(found):
        entries.append(
            {
                "cveId": cve_id or None,
                "severity": SERIOUS[rank],
                "firstFound": first_found or None,
            }
        )
    return entries


def _first_found(row: Mapping[str, Any], key: str | None) -> str | None:
    dates = _present_dates([row], key, "cveFindings first found date")
    return dates[0] if dates else None


def _present_dates(rows: Iterable[Mapping[str, Any]], key: str | None, label: str) -> list[str]:
    texts = (_cell(row, key) for row in rows)
    return [t for t in texts if t is not None and parse_timestamp(t, label).year > 1]


def _standards(rows: list[Mapping[str, Any]], config: FindingConfig) -> list[StandardEntry]:
    f = config.fields
    found = {
        (
            _cell(row, f["standard"]) or "",
            _cell(row, f["standardVersion"]) or "",
            _cell(row, f["profile"]) or "",
        )
        for row in rows
    }
    return [
        {"standard": s or None, "standardVersion": v or None, "profile": p or None}
        for s, v, p in sorted(found)
        if s or v or p
    ]


def _rule_groups(
    groups: Groups | None, rule_ids: list[str], failed_ids: list[str]
) -> list[GroupEntry] | None:
    return None if groups is None else match_groups(groups, examined=rule_ids, flagged=failed_ids)


def _counts(values: Iterable[str | None]) -> list[CountEntry]:
    counted = Counter(values)
    return [
        {"value": value, "count": counted[value]}
        for value in sorted(counted, key=lambda v: v or "")
    ]


def _distinct(values: Iterable[str | None]) -> list[str]:
    return sorted({value for value in values if value is not None})


def _error_count(rows: list[Mapping[str, Any]], config: FindingConfig) -> int | None:
    category = config.fields["category"]
    if category is None:
        return None
    return sum(1 for row in rows if _same(_cell(row, category), config.error_category))


def _rows(value: Any, label: str) -> list[Mapping[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(row, Mapping) for row in value):
        raise MappingError(f"{label}: expected a list of objects")
    return value


def _cell(row: Mapping[str, Any], key: str | None) -> str | None:
    if key is None:
        return None
    value = row.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise MappingError(f"{key}: expected text, got {type(value).__name__}")
    return usable_text(value)


def _same(value: str | None, expected: str) -> bool:
    return value is not None and value.strip().casefold() == expected.strip().casefold()


def _application(item: Mapping[str, Any], node: Mapping[str, Any]) -> ApplicationEntry:
    name = item.get("name")
    if not isinstance(name, str) or not name:
        raise MappingError(f"installedApplications on endpoint {node.get('id')!r}: no usable name")
    return _shared_entry(name, _cell(item, "version"))


# The same application repeats across thousands of endpoints; entries are never mutated.
@lru_cache(maxsize=65536)
def _shared_entry(name: str, version: str | None) -> ApplicationEntry:
    return {"name": name, "version": version}


def _display(application: ApplicationEntry) -> str:
    version = application["version"]
    return f"{application['name']} {version}" if version else application["name"]
