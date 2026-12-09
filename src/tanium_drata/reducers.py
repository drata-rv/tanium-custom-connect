from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from tanium_drata.config import FindingConfig
from tanium_drata.errors import MappingError
from tanium_drata.groups import Groups, matching_groups
from tanium_drata.markers import usable_text
from tanium_drata.models import (
    Application,
    ComplyEvidence,
    ComplyStandard,
    GroupMatch,
    SoftwareEvidence,
    VulnEvidence,
)

SEVERITIES = ("critical", "high", "medium", "low")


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
    return max(values, key=lambda text: parse_timestamp(text, label)) if values else None


def earliest(values: list[str], label: str) -> str | None:
    return min(values, key=lambda text: parse_timestamp(text, label)) if values else None


def parse_count(values: list[str] | None) -> int | None:
    if values is None or len(values) != 1:
        return None
    text = values[0].strip()
    return int(text) if text.isdigit() else None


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
        key=lambda app: (app.name, app.version or ""),
    )
    matched = None
    if groups is not None:
        matches = matching_groups(groups, [_display(app) for app in applications])
        matched = [GroupMatch(m["group"], m["count"], m["items"]) for m in matches]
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
    comply = None
    vulnerabilities = None
    if "comply" in modules:
        rows = container.get("complianceFindings")
        comply = (
            None
            if rows is None
            else _comply(_rows(rows, "complianceFindings"), config, rule_groups)
        )
    if "vulnerabilities" in modules:
        rows = container.get("cveFindings")
        vulnerabilities = (
            None if rows is None else _vulnerabilities(_rows(rows, "cveFindings"), config)
        )
    return FindingsEvidence(comply, vulnerabilities)


def _comply(
    rows: list[Mapping[str, Any]], config: FindingConfig, rule_groups: Groups | None
) -> ComplyEvidence:
    f = config.fields
    failed = [row for row in rows if _same(_cell(row, f["state"]), config.fail_state)]
    rule_ids = sorted({r for row in failed if (r := _cell(row, f["ruleId"])) is not None})
    standards = {
        (_cell(row, f["standard"]), _cell(row, f["standardVersion"]), _cell(row, f["profile"]))
        for row in rows
    }
    scans = [d for row in rows if (d := _cell(row, f["complianceScanDate"])) is not None]
    matched = None
    if rule_groups is not None:
        matches = matching_groups(rule_groups, rule_ids)
        matched = [GroupMatch(m["group"], m["count"], m["items"]) for m in matches]
    return ComplyEvidence(
        comply_standards=[
            ComplyStandard(*key) for key in sorted(standards, key=_standard_key) if any(key)
        ],
        comply_last_scan=latest(scans, "complianceFindings scan date"),
        comply_fail_count=len(failed),
        comply_error_count=_error_count(rows, config),
        comply_failed_rule_ids=rule_ids,
        comply_rule_groups=matched,
    )


def _vulnerabilities(rows: list[Mapping[str, Any]], config: FindingConfig) -> VulnEvidence:
    f = config.fields
    buckets: dict[str, list[Mapping[str, Any]]] = {name: [] for name in (*SEVERITIES, "other")}
    for row in rows:
        severity = (_cell(row, f["severity"]) or "").casefold()
        buckets[severity if severity in SEVERITIES else "other"].append(row)
    scans = [d for row in rows if (d := _cell(row, f["cveScanDate"])) is not None]

    def oldest(name: str) -> str | None:
        found = [d for row in buckets[name] if (d := _cell(row, f["cveFirstFound"])) is not None]
        return earliest(found, "cveFindings first found date")

    def ids(name: str) -> list[str]:
        return sorted({i for row in buckets[name] if (i := _cell(row, f["cveId"])) is not None})

    return VulnEvidence(
        vuln_last_scan=latest(scans, "cveFindings scan date"),
        vuln_critical_count=len(buckets["critical"]),
        vuln_high_count=len(buckets["high"]),
        vuln_medium_count=len(buckets["medium"]),
        vuln_low_count=len(buckets["low"]),
        vuln_other_count=len(buckets["other"]),
        vuln_oldest_critical_first_found=oldest("critical"),
        vuln_oldest_high_first_found=oldest("high"),
        vuln_oldest_medium_first_found=oldest("medium"),
        vuln_oldest_low_first_found=oldest("low"),
        vuln_critical_cve_ids=ids("critical") if f["cveId"] else None,
        vuln_high_cve_ids=ids("high") if f["cveId"] else None,
    )


def _rows(value: Any, label: str) -> list[Mapping[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(row, Mapping) for row in value):
        raise MappingError(f"{label}: expected a list of objects")
    return value


def _error_count(rows: list[Mapping[str, Any]], config: FindingConfig) -> int | None:
    category = config.fields["category"]
    if category is None:
        return None
    return sum(1 for row in rows if _same(_cell(row, category), config.error_category))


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
    return value is not None and value.casefold() == expected.casefold()


def _standard_key(key: tuple[str | None, str | None, str | None]) -> tuple[str, str, str]:
    return (key[0] or "", key[1] or "", key[2] or "")


def _application(item: Mapping[str, Any], node: Mapping[str, Any]) -> Application:
    name = item.get("name")
    if not isinstance(name, str) or not name:
        raise MappingError(f"installedApplications on endpoint {node.get('id')!r}: no usable name")
    return Application(name, _cell(item, "version"))


def _display(application: Application) -> str:
    return f"{application.name} {application.version}" if application.version else application.name
