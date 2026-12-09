import logging
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, TypeVar

from tanium_drata.config import PATCH_SENSOR_FIELDS, SensorNames
from tanium_drata.errors import MappingError
from tanium_drata.markers import is_unavailable
from tanium_drata.models import (
    ComplyEvidence,
    DeviceRecord,
    OperatingSystem,
    PatchEvidence,
    PrimaryUser,
    Sentinel,
    SoftwareEvidence,
    VulnEvidence,
    WindowsDefender,
)
from tanium_drata.reducers import parse_count, parse_flag

logger = logging.getLogger(__name__)

E = TypeVar("E")


@dataclass(frozen=True)
class Enrichment:
    modules: frozenset[str] = frozenset()
    software: Mapping[str, SoftwareEvidence] | None = None
    comply: Mapping[str, ComplyEvidence] | None = None
    vulnerabilities: Mapping[str, VulnEvidence] | None = None


class GapLog:
    """Counts fields Tanium could not supply so each is reported once per run."""

    def __init__(self, skipped: frozenset[str] = frozenset()) -> None:
        self._skipped = skipped
        self._missing: Counter[str] = Counter()
        self._unconfigured: list[str] = []
        self._layouts: dict[str, set[str]] = {}

    def missing(self, field_name: str) -> None:
        if field_name.split(".")[0] not in self._skipped:
            self._missing[field_name] += 1

    def layout(self, sensor: str, column: str) -> None:
        self._layouts.setdefault(sensor, set()).add(column)

    def unconfigured(self, field_name: str) -> None:
        self._unconfigured.append(field_name)

    def report(self, endpoint_count: int) -> None:
        for field_name in sorted(self._skipped):
            logger.warning("%s: skipped by TANIUM_SKIP_FIELDS, null on every endpoint", field_name)
        for sensor, columns in sorted(self._layouts.items()):
            logger.warning(
                "sensor %r also returned column(s) %s; only a column named like the sensor is read",
                sensor,
                sorted(columns),
            )
        for field_name in self._unconfigured:
            logger.warning("%s: no Tanium source configured, null on every endpoint", field_name)
        for field_name, count in sorted(self._missing.items()):
            logger.warning(
                "%s: Tanium supplied no value on %d of %d endpoints",
                field_name,
                count,
                endpoint_count,
            )


def map_endpoints(
    nodes: Iterable[Mapping[str, Any]],
    sensors: SensorNames,
    skip_fields: frozenset[str] = frozenset(),
    enrichment: Enrichment = Enrichment(),
) -> list[DeviceRecord]:
    gaps = GapLog(skip_fields)
    for field_name, sensor in sensors.by_field().items():
        patch_off = field_name in PATCH_SENSOR_FIELDS and "patch" not in enrichment.modules
        if sensor is None and not patch_off:
            gaps.unconfigured(field_name)
    records = [_map_node(node, sensors, gaps, enrichment) for node in nodes]
    gaps.report(len(records))
    return records


def _map_node(
    node: Mapping[str, Any], sensors: SensorNames, gaps: GapLog, enrichment: Enrichment
) -> DeviceRecord:
    text = _TextReader(node, gaps).read
    readings = _readings_by_sensor(node, gaps)
    return DeviceRecord(
        id=_identifier(node, "id"),
        name=_required_text(node, "name"),
        computer_id=_optional_identifier(node, "computerID", gaps),
        domain_name=text("domainName"),
        serial_number=text("serialNumber"),
        system_uuid=text("systemUUID"),
        manufacturer=text("manufacturer"),
        model=text("model"),
        chassis_type=text("chassisType"),
        is_virtual=_flag(node.get("isVirtual"), "isVirtual", gaps),
        ip_address=text("ipAddress"),
        mac_addresses=_text_list(node.get("macAddresses"), "macAddresses", gaps),
        eid_first_seen=text("eidFirstSeen"),
        eid_last_seen=text("eidLastSeen"),
        last_logged_in_user=text("lastLoggedInUser"),
        primary_user=_primary_user(node, gaps),
        os=_operating_system(node, gaps),
        sentinel=Sentinel(windows_defender=_windows_defender(node, gaps)),
        is_encrypted=_flag(node.get("isEncrypted"), "isEncrypted", gaps),
        disk_encryption_status=_reading(
            readings, sensors.disk_encryption, "diskEncryptionStatus", gaps
        ),
        firewall_status=_reading(readings, sensors.firewall, "firewallStatus", gaps),
        screen_saver_active=_reading(readings, sensors.screen_saver, "screenSaverActive", gaps),
        screen_lock_timeout=_reading(
            readings, sensors.screen_lock_timeout, "screenLockTimeout", gaps
        ),
        os_auto_update=_reading(readings, sensors.auto_update, "osAutoUpdate", gaps),
        antivirus_registered=_reading(readings, sensors.antivirus, "antivirusRegistered", gaps),
        software=_evidence(
            enrichment.software, node, SoftwareEvidence, "installedSoftwareCount", gaps
        ),
        comply=_evidence(enrichment.comply, node, ComplyEvidence, "complyFindingCount", gaps),
        vulnerabilities=_evidence(
            enrichment.vulnerabilities, node, VulnEvidence, "vulnFindingCount", gaps
        ),
        patch=_patch(readings, sensors, gaps),
    )


def _primary_user(node: Mapping[str, Any], gaps: GapLog) -> PrimaryUser:
    read = _TextReader(_object(node, "primaryUser"), gaps).read
    return PrimaryUser(
        name=read("name", "primaryUser.name"), email=read("email", "primaryUser.email")
    )


def _operating_system(node: Mapping[str, Any], gaps: GapLog) -> OperatingSystem:
    read = _TextReader(_object(node, "os"), gaps).read
    return OperatingSystem(
        name=read("name", "os.name"),
        platform=read("platform", "os.platform"),
        generation=read("generation", "os.generation"),
    )


def _evidence(
    found: Mapping[str, E] | None,
    node: Mapping[str, Any],
    empty: Callable[[], E],
    label: str,
    gaps: GapLog,
) -> E:
    if found is None:
        return empty()
    evidence = found.get(str(node["id"]))
    if evidence is None:
        gaps.missing(label)
        return empty()
    return evidence


def _patch(readings: Mapping[str, list[str]], sensors: SensorNames, gaps: GapLog) -> PatchEvidence:
    count = _reading(readings, sensors.patch_count, "patchApplicablePatchCount", gaps)
    aged = _reading(readings, sensors.patch_aged, "patchHasAgedApplicablePatches", gaps)
    compliance = _reading(readings, sensors.patch_compliance, "patchListCompliance", gaps)
    return PatchEvidence(
        patch_applicable_patch_count=count,
        patch_has_aged_applicable_patches=aged,
        patch_list_compliance=compliance,
        patch_applicable_count=_parsed(parse_count, count, "patchApplicableCount", gaps),
        patch_has_aged=_parsed(parse_flag, aged, "patchHasAged", gaps),
    )


def _parsed(
    parse: Callable[[list[str] | None], E | None],
    values: list[str] | None,
    label: str,
    gaps: GapLog,
) -> E | None:
    if values is None:
        return None
    result = parse(values)
    if result is None:
        gaps.missing(label)
    return result


def _windows_defender(node: Mapping[str, Any], gaps: GapLog) -> WindowsDefender:
    defender = _object(_object(node, "sentinel"), "windowsDefender")
    read = _TextReader(defender, gaps).read
    prefix = "sentinel.windowsDefender."
    return WindowsDefender(
        installed=read("installed", prefix + "installed"),
        antivirus_enabled=read("antivirusEnabled", prefix + "antivirusEnabled"),
        anti_spyware_enabled=read("antiSpywareEnabled", prefix + "antiSpywareEnabled"),
        healthy=read("healthy", prefix + "healthy"),
        antivirus_signature_update_age=read(
            "antivirusSignatureUpdateAge", prefix + "antivirusSignatureUpdateAge"
        ),
        client_version=read("clientVersion", prefix + "clientVersion"),
        process_enabled=read("processEnabled", prefix + "processEnabled"),
        quick_scan_age=read("quickScanAge", prefix + "quickScanAge"),
    )


class _TextReader:
    def __init__(self, source: Mapping[str, Any], gaps: GapLog) -> None:
        self._source = source
        self._gaps = gaps

    def read(self, key: str, label: str | None = None) -> str | None:
        value = self._source.get(key)
        name = label or key
        if value is None:
            self._gaps.missing(name)
            return None
        if not isinstance(value, str):
            raise MappingError(f"{name}: expected text, got {type(value).__name__}")
        if is_unavailable(value):
            self._gaps.missing(name)
            return None
        return value


def _object(source: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = source.get(key)
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise MappingError(f"{key}: expected object, got {type(value).__name__}")
    return value


def _identifier(node: Mapping[str, Any], key: str) -> str:
    value = node.get(key)
    if isinstance(value, bool) or not isinstance(value, str | int) or str(value) == "":
        raise MappingError(f"endpoint without usable {key}: {_describe(node)}")
    return str(value)


def _optional_identifier(node: Mapping[str, Any], key: str, gaps: GapLog) -> str | None:
    if node.get(key) is None:
        gaps.missing(key)
        return None
    return _identifier(node, key)


def _required_text(node: Mapping[str, Any], key: str) -> str:
    value = node.get(key)
    if not isinstance(value, str) or not value or is_unavailable(value):
        raise MappingError(f"endpoint {node.get('id')!r} without usable {key}")
    return value


def _describe(node: Mapping[str, Any]) -> str:
    return f"name={node.get('name')!r}"


def _flag(value: Any, label: str, gaps: GapLog) -> bool | None:
    if value is None or (isinstance(value, str) and is_unavailable(value)):
        gaps.missing(label)
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    hint = (
        " (TANIUM_SKIP_FIELDS=isEncrypted publishes null instead)" if label == "isEncrypted" else ""
    )
    raise MappingError(f"{label}: expected true or false, got {value!r}{hint}")


def _text_list(value: Any, label: str, gaps: GapLog) -> list[str] | None:
    if value is None:
        gaps.missing(label)
        return None
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise MappingError(f"{label}: expected list of text, got {value!r}")
    return _usable_values(value, label, gaps)


def _usable_values(values: list[str], label: str, gaps: GapLog) -> list[str] | None:
    if not values or all(is_unavailable(item) for item in values):
        gaps.missing(label)
        return None
    return values


def _readings_by_sensor(node: Mapping[str, Any], gaps: GapLog) -> dict[str, list[str]]:
    container = node.get("sensorReadings")
    columns = container.get("columns") if isinstance(container, Mapping) else None
    if columns is not None and not isinstance(columns, list):
        raise MappingError("sensorReadings.columns is not a list")
    readings: dict[str, list[str]] = {}
    for column in columns or []:
        sensor_name = _column_sensor_name(column)
        if sensor_name is None:
            continue
        # Only a column named like its sensor has a documented layout; others are skipped.
        if column.get("name") != sensor_name:
            gaps.layout(sensor_name, str(column.get("name")))
            continue
        if sensor_name in readings:
            raise MappingError(f"sensor {sensor_name!r} returned more than one matching column")
        readings[sensor_name] = _column_values(column, sensor_name)
    return readings


def _column_sensor_name(column: Any) -> str | None:
    if not isinstance(column, Mapping):
        raise MappingError("sensorReadings column is not an object")
    sensor = column.get("sensor")
    name = sensor.get("name") if isinstance(sensor, Mapping) else None
    return name if isinstance(name, str) else None


def _column_values(column: Mapping[str, Any], sensor_name: str) -> list[str]:
    values = column.get("values") or []
    if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
        raise MappingError(f"sensor {sensor_name!r}: values must be a list of text")
    return values


def _reading(
    readings: Mapping[str, list[str]], sensor: str | None, field_name: str, gaps: GapLog
) -> list[str] | None:
    if sensor is None:
        return None
    if sensor not in readings:
        gaps.missing(field_name)
        return None
    return _usable_values(readings[sensor], field_name, gaps)
