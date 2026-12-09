from dataclasses import asdict, dataclass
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

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = _camel_keys(asdict(self))
        return payload


def _camel_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {_camel(key): _camel_keys(item) for key, item in value.items()}
    return value


TANIUM_SPELLINGS = {"computer_id": "computerID", "system_uuid": "systemUUID"}


def _camel(snake: str) -> str:
    if snake in TANIUM_SPELLINGS:
        return TANIUM_SPELLINGS[snake]
    head, *rest = snake.split("_")
    return head + "".join(part.capitalize() for part in rest)
