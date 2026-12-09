from dataclasses import dataclass, field, fields, is_dataclass
from typing import Any, TypedDict


@dataclass(frozen=True)
class PrimaryUser:
    name: str | None
    email: str | None


@dataclass(frozen=True)
class OperatingSystem:
    name: str | None
    platform: str | None
    generation: str | None


@dataclass(frozen=True)
class WindowsDefender:
    installed: str | None
    antivirus_enabled: str | None
    anti_spyware_enabled: str | None
    healthy: str | None
    antivirus_signature_update_age: str | None
    client_version: str | None
    process_enabled: str | None
    quick_scan_age: str | None


@dataclass(frozen=True)
class Sentinel:
    windows_defender: WindowsDefender


class ApplicationEntry(TypedDict):
    name: str
    version: str | None


class GroupEntry(TypedDict):
    group: str
    count: int
    evaluated: int
    items: list[str]


class StandardEntry(TypedDict):
    standard: str | None
    standardVersion: str | None
    profile: str | None


class CountEntry(TypedDict):
    value: str | None
    count: int


class SeriousFindingEntry(TypedDict):
    cveId: str | None
    severity: str
    firstFound: str | None


@dataclass(frozen=True)
class SoftwareEvidence:
    installed_software: list[ApplicationEntry] | None = None
    installed_software_count: int | None = None
    software_groups: list[GroupEntry] | None = None


@dataclass(frozen=True)
class ComplyEvidence:
    comply_standards: list[StandardEntry] | None = None
    comply_last_scan: str | None = None
    comply_finding_count: int | None = None
    comply_fail_count: int | None = None
    comply_error_count: int | None = None
    comply_failed_rule_ids: list[str] | None = None
    comply_rule_groups: list[GroupEntry] | None = None
    comply_state_counts: list[CountEntry] | None = None
    comply_category_counts: list[CountEntry] | None = None


@dataclass(frozen=True)
class VulnEvidence:
    vuln_last_scan: str | None = None
    vuln_finding_count: int | None = None
    vuln_critical_count: int | None = None
    vuln_high_count: int | None = None
    vuln_medium_count: int | None = None
    vuln_low_count: int | None = None
    vuln_other_count: int | None = None
    vuln_oldest_critical_first_found: str | None = None
    vuln_oldest_high_first_found: str | None = None
    vuln_oldest_medium_first_found: str | None = None
    vuln_oldest_low_first_found: str | None = None
    vuln_critical_high_findings: list[SeriousFindingEntry] | None = None
    vuln_severity_counts: list[CountEntry] | None = None


@dataclass(frozen=True)
class PatchEvidence:
    patch_applicable_patch_count: list[str] | None = None
    patch_has_aged_applicable_patches: list[str] | None = None
    patch_list_compliance: list[str] | None = None
    patch_applicable_count: int | None = None
    patch_has_aged: bool | None = None


@dataclass(frozen=True)
class DeviceRecord:
    id: str
    name: str
    computer_id: str | None
    domain_name: str | None
    serial_number: str | None
    system_uuid: str | None
    manufacturer: str | None
    model: str | None
    chassis_type: str | None
    is_virtual: bool | None
    ip_address: str | None
    mac_addresses: list[str] | None
    eid_first_seen: str | None
    eid_last_seen: str | None
    last_logged_in_user: str | None
    primary_user: PrimaryUser
    os: OperatingSystem
    sentinel: Sentinel
    is_encrypted: bool | None
    disk_encryption_status: list[str] | None
    firewall_status: list[str] | None
    screen_saver_active: list[str] | None
    screen_lock_timeout: list[str] | None
    os_auto_update: list[str] | None
    antivirus_registered: list[str] | None
    software: SoftwareEvidence = field(default_factory=SoftwareEvidence)
    comply: ComplyEvidence = field(default_factory=ComplyEvidence)
    vulnerabilities: VulnEvidence = field(default_factory=VulnEvidence)
    patch: PatchEvidence = field(default_factory=PatchEvidence)

    def to_payload(self) -> dict[str, Any]:
        data = _attributes(self)
        for group in EVIDENCE_GROUPS:
            data.update(_attributes(data.pop(group)))
        return {_camel(name): _plain(value) for name, value in data.items()}


EVIDENCE_GROUPS = ("software", "comply", "vulnerabilities", "patch")


def _attributes(instance: Any) -> dict[str, Any]:
    return {item.name: getattr(instance, item.name) for item in fields(instance)}


def _plain(value: Any) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return {_camel(name): _plain(item) for name, item in _attributes(value).items()}
    return value


TANIUM_SPELLINGS = {"computer_id": "computerID", "system_uuid": "systemUUID"}


def _camel(snake: str) -> str:
    if snake in TANIUM_SPELLINGS:
        return TANIUM_SPELLINGS[snake]
    head, *rest = snake.split("_")
    return head + "".join(part.capitalize() for part in rest)
