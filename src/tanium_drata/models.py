from dataclasses import asdict, dataclass, field
from typing import Any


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


@dataclass(frozen=True)
class Application:
    name: str
    version: str | None


@dataclass(frozen=True)
class GroupMatch:
    group: str
    count: int
    items: list[str]


@dataclass(frozen=True)
class ComplyStandard:
    standard: str | None
    standard_version: str | None
    profile: str | None


@dataclass(frozen=True)
class SoftwareEvidence:
    installed_software: list[Application] | None = None
    installed_software_count: int | None = None
    software_groups: list[GroupMatch] | None = None


@dataclass(frozen=True)
class ComplyEvidence:
    comply_standards: list[ComplyStandard] | None = None
    comply_last_scan: str | None = None
    comply_fail_count: int | None = None
    comply_error_count: int | None = None
    comply_failed_rule_ids: list[str] | None = None
    comply_rule_groups: list[GroupMatch] | None = None


@dataclass(frozen=True)
class VulnEvidence:
    vuln_last_scan: str | None = None
    vuln_critical_count: int | None = None
    vuln_high_count: int | None = None
    vuln_medium_count: int | None = None
    vuln_low_count: int | None = None
    vuln_other_count: int | None = None
    vuln_oldest_critical_first_found: str | None = None
    vuln_oldest_high_first_found: str | None = None
    vuln_oldest_medium_first_found: str | None = None
    vuln_oldest_low_first_found: str | None = None
    vuln_critical_cve_ids: list[str] | None = None
    vuln_high_cve_ids: list[str] | None = None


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
        data = asdict(self)
        for group in EVIDENCE_GROUPS:
            data.update(data.pop(group))
        payload: dict[str, Any] = _camel_keys(data)
        return payload


EVIDENCE_GROUPS = ("software", "comply", "vulnerabilities", "patch")


def _camel_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {_camel(key): _camel_keys(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_camel_keys(item) for item in value]
    return value


TANIUM_SPELLINGS = {"computer_id": "computerID", "system_uuid": "systemUUID"}


def _camel(snake: str) -> str:
    if snake in TANIUM_SPELLINGS:
        return TANIUM_SPELLINGS[snake]
    head, *rest = snake.split("_")
    return head + "".join(part.capitalize() for part in rest)
