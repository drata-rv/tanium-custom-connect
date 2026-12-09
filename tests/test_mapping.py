import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from gateway import PATCH_SENSORS, PATCH_VALUES, enrichment_from_fixtures
from tanium_drata.config import SensorNames, load_tanium_config
from tanium_drata.errors import MappingError
from tanium_drata.mapping import Enrichment, map_endpoints
from tanium_drata.models import DeviceRecord

Nodes = list[dict[str, Any]]


@pytest.fixture
def sensors(env: dict[str, str]) -> SensorNames:
    return load_tanium_config(env).sensors


@pytest.fixture
def nodes(load_fixture: Callable[[str], Any]) -> Nodes:
    page1 = load_fixture("tanium_endpoints_page1.json")["data"]["endpoints"]["edges"]
    page2 = load_fixture("tanium_endpoints_page2_last.json")["data"]["endpoints"]["edges"]
    return [edge["node"] for edge in page1 + page2]


@pytest.fixture
def records(nodes: Nodes, sensors: SensorNames) -> dict[str, DeviceRecord]:
    return {record.id: record for record in map_endpoints(nodes, sensors)}


def test_windows_endpoint_maps_every_documented_field(records: dict[str, DeviceRecord]) -> None:
    payload = records["100001"].to_payload()
    assert payload["id"] == "100001"
    assert payload["name"] == "win-lt-0142.example.com"
    assert payload["computerID"] == "2847561934"
    assert payload["systemUUID"] == "00000000-0000-0000-0000-000000000001"
    assert payload["serialNumber"] == "TEST-SERIAL-001"
    assert payload["primaryUser"] == {"name": "Jane Doe", "email": "jane.doe@example.com"}
    assert payload["os"]["generation"] == "Windows 11"
    assert payload["eidLastSeen"] == "2026-12-08T15:41:07Z"
    assert payload["isEncrypted"] is True
    assert payload["diskEncryptionStatus"] == ["C: Encrypted"]
    assert payload["firewallStatus"] == ["Enabled"]
    assert payload["antivirusRegistered"] == ["Example Antivirus"]
    assert payload["sentinel"]["windowsDefender"]["antivirusEnabled"] == "True"


def test_unavailable_markers_become_none(records: dict[str, DeviceRecord]) -> None:
    linux = records["100003"]
    assert linux.system_uuid is None
    assert linux.disk_encryption_status is None
    assert linux.firewall_status is None
    assert linux.antivirus_registered is None
    assert linux.primary_user.email is None
    assert linux.sentinel.windows_defender.installed is None


def test_unavailable_firmware_text_is_kept_verbatim(records: dict[str, DeviceRecord]) -> None:
    assert records["100003"].serial_number == "Not Specified"


def test_mac_firewall_marker_is_none_but_encryption_is_kept(
    records: dict[str, DeviceRecord],
) -> None:
    assert records["100002"].firewall_status is None
    assert records["100002"].disk_encryption_status == ["FileVault On"]


def test_numeric_id_becomes_string_and_null_computer_id_is_none(
    records: dict[str, DeviceRecord],
) -> None:
    assert records["100004"].id == "100004"
    assert records["100004"].computer_id is None


def test_string_booleans_are_parsed(records: dict[str, DeviceRecord]) -> None:
    assert records["100004"].is_virtual is True
    assert records["100004"].is_encrypted is False


def test_multi_value_sensor_keeps_every_raw_value(records: dict[str, DeviceRecord]) -> None:
    assert records["100004"].disk_encryption_status == ["C: Not Encrypted", "D: Encrypted"]


def test_missing_sensor_column_is_none(records: dict[str, DeviceRecord]) -> None:
    assert records["100004"].screen_saver_active is None
    assert records["100004"].antivirus_registered is None


def test_null_objects_and_lists_become_none_leaves(records: dict[str, DeviceRecord]) -> None:
    vm = records["100004"]
    assert vm.primary_user.name is None
    assert vm.mac_addresses is None


def test_unconfigured_sensors_are_always_none(records: dict[str, DeviceRecord]) -> None:
    assert all(r.screen_lock_timeout is None and r.os_auto_update is None for r in records.values())


def test_configured_gap_sensor_is_read(nodes: Nodes, env: dict[str, str]) -> None:
    env["TANIUM_SENSOR_AUTO_UPDATE"] = "Example Auto Update Policy"
    nodes[0]["sensorReadings"]["columns"].append(
        {
            "name": "Example Auto Update Policy",
            "values": ["Automatic"],
            "sensor": {"name": "Example Auto Update Policy"},
        }
    )
    mapped = map_endpoints(nodes, load_tanium_config(env).sensors)
    assert mapped[0].os_auto_update == ["Automatic"]
    assert mapped[1].os_auto_update is None


def test_each_gap_is_logged_once_with_a_count(
    nodes: Nodes, sensors: SensorNames, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        map_endpoints(nodes, sensors)
    firewall = [r for r in caplog.records if "firewallStatus" in r.getMessage()]
    assert len(firewall) == 1
    assert "2 of 4 endpoints" in firewall[0].getMessage()


def test_unconfigured_sources_are_logged_once(
    nodes: Nodes, sensors: SensorNames, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        map_endpoints(nodes, sensors)
    for name in ("screenLockTimeout", "osAutoUpdate"):
        matches = [r for r in caplog.records if name in r.getMessage()]
        assert len(matches) == 1
        assert "no Tanium source configured" in matches[0].getMessage()


def test_partial_error_node_maps_with_gaps(
    load_fixture: Callable[[str], Any], sensors: SensorNames
) -> None:
    body = load_fixture("tanium_endpoints_partial_error.json")
    node = body["data"]["endpoints"]["edges"][0]["node"]
    record = map_endpoints([node], sensors)[0]
    assert record.disk_encryption_status == ["C: Encrypted"]
    assert record.firewall_status is None
    assert record.serial_number is None


@pytest.mark.parametrize("bad_id", [None, "", True, 1.5, ["1"]])
def test_endpoint_without_usable_id_fails(nodes: Nodes, sensors: SensorNames, bad_id: Any) -> None:
    nodes[0]["id"] = bad_id
    with pytest.raises(MappingError, match="usable id"):
        map_endpoints(nodes, sensors)


@pytest.mark.parametrize("bad_name", [None, "", "[no results]", 12])
def test_endpoint_without_usable_name_fails(
    nodes: Nodes, sensors: SensorNames, bad_name: Any
) -> None:
    nodes[0]["name"] = bad_name
    with pytest.raises(MappingError, match="usable name"):
        map_endpoints(nodes, sensors)


def test_unexpected_text_type_fails_loudly(nodes: Nodes, sensors: SensorNames) -> None:
    nodes[0]["model"] = 42
    with pytest.raises(MappingError, match="model: expected text"):
        map_endpoints(nodes, sensors)


def test_unexpected_flag_value_fails_loudly(nodes: Nodes, sensors: SensorNames) -> None:
    nodes[0]["isEncrypted"] = "maybe"
    with pytest.raises(MappingError, match="isEncrypted"):
        map_endpoints(nodes, sensors)


def test_two_matching_columns_for_one_sensor_fail(nodes: Nodes, sensors: SensorNames) -> None:
    nodes[0]["sensorReadings"]["columns"].append(nodes[0]["sensorReadings"]["columns"][0])
    with pytest.raises(MappingError, match="more than one matching column"):
        map_endpoints(nodes, sensors)


def test_column_not_named_like_its_sensor_is_ignored(nodes: Nodes, sensors: SensorNames) -> None:
    column = nodes[0]["sensorReadings"]["columns"][0]
    column["name"] = "Volume"
    assert map_endpoints(nodes, sensors)[0].disk_encryption_status is None


def test_payload_uses_tanium_field_spellings(records: dict[str, DeviceRecord]) -> None:
    keys = set(records["100001"].to_payload())
    assert {"computerID", "systemUUID", "eidLastSeen", "isVirtual", "macAddresses"} <= keys
    assert not keys & {"computer_id", "system_uuid", "computerId", "systemUuid"}


@pytest.mark.parametrize("column", ["text", {"name": "x", "sensor": {"name": "x"}, "values": [1]}])
def test_malformed_sensor_columns_fail_loudly(
    nodes: Nodes, sensors: SensorNames, column: Any
) -> None:
    nodes[0]["sensorReadings"]["columns"].append(column)
    with pytest.raises(MappingError):
        map_endpoints(nodes, sensors)


def test_every_sensor_field_name_is_a_payload_key(records: dict[str, DeviceRecord]) -> None:
    from tanium_drata.config import SENSOR_FIELD_NAMES

    assert set(SENSOR_FIELD_NAMES) <= set(records["100001"].to_payload())


def test_skipped_groups_are_reported_as_skipped_not_as_tanium_gaps(
    nodes: Nodes, sensors: SensorNames, caplog: pytest.LogCaptureFixture
) -> None:
    for node in nodes:
        node.pop("sentinel", None)
        node.pop("isEncrypted", None)
    with caplog.at_level(logging.WARNING):
        map_endpoints(nodes, sensors, frozenset({"sentinel", "isEncrypted"}))
    assert "sentinel: skipped by TANIUM_SKIP_FIELDS" in caplog.text
    assert "isEncrypted: skipped by TANIUM_SKIP_FIELDS" in caplog.text
    assert "sentinel.windowsDefender" not in caplog.text
    assert "isEncrypted: Tanium supplied no value" not in caplog.text
    assert "primaryUser.email: Tanium supplied no value" in caplog.text


def test_extra_sensor_columns_are_reported_once_per_sensor(
    nodes: Nodes, sensors: SensorNames, caplog: pytest.LogCaptureFixture
) -> None:
    for node in nodes:
        node["sensorReadings"] = {
            "columns": [
                {
                    "name": "Volume",
                    "values": ["C:"],
                    "sensor": {"name": "Storage Encryption Status"},
                },
                {
                    "name": "State",
                    "values": ["On"],
                    "sensor": {"name": "Storage Encryption Status"},
                },
            ]
        }
    with caplog.at_level(logging.WARNING):
        mapped = map_endpoints(nodes, sensors)
    layout = [r for r in caplog.records if "also returned column" in r.getMessage()]
    assert len(layout) == 1
    assert "['State', 'Volume']" in layout[0].getMessage()
    assert mapped[0].disk_encryption_status is None


@pytest.mark.parametrize("columns", [5, True, "text", {"a": 1}])
def test_non_list_sensor_columns_fail_loudly(
    nodes: Nodes, sensors: SensorNames, columns: Any
) -> None:
    nodes[0]["sensorReadings"] = {"columns": columns}
    with pytest.raises(MappingError, match="columns is not a list"):
        map_endpoints(nodes, sensors)


def test_is_encrypted_error_mentions_the_skip_option(nodes: Nodes, sensors: SensorNames) -> None:
    nodes[0]["isEncrypted"] = "Fully Encrypted"
    with pytest.raises(MappingError, match="TANIUM_SKIP_FIELDS=isEncrypted"):
        map_endpoints(nodes, sensors)


def test_other_flag_errors_do_not_mention_skipping(nodes: Nodes, sensors: SensorNames) -> None:
    nodes[0]["isVirtual"] = "sometimes"
    with pytest.raises(MappingError) as caught:
        map_endpoints(nodes, sensors)
    assert "TANIUM_SKIP_FIELDS" not in str(caught.value)


ALL_MODULES = "software,comply,vulnerabilities,patch"


def cis_env(env: dict[str, str], tmp_path: Path, groups: bool = True) -> dict[str, str]:
    env["TANIUM_MODULES"] = ALL_MODULES
    if groups:
        software = tmp_path / "software.json"
        rules = tmp_path / "rules.json"
        software.write_text('{"unauthorized": ["^torrent"]}')
        rules.write_text('{"logging": ["audit"]}')
        env["TANIUM_SOFTWARE_GROUPS_FILE"] = str(software)
        env["TANIUM_RULE_GROUPS_FILE"] = str(rules)
    return env


@pytest.fixture
def cis_payloads(
    env: dict[str, str], tmp_path: Path, nodes: Nodes, load_fixture: Callable[[str], Any]
) -> dict[str, dict[str, Any]]:
    config = load_tanium_config(cis_env(env, tmp_path))
    for node in nodes:
        values = PATCH_VALUES[str(node["id"])]
        node["sensorReadings"]["columns"] += [
            {"name": sensor, "values": value, "sensor": {"name": sensor}}
            for sensor, value in zip(PATCH_SENSORS, values, strict=True)
        ]
    enrichment = enrichment_from_fixtures(load_fixture, config)
    records = map_endpoints(nodes, config.sensors, config.skip_fields, enrichment)
    return {record.id: record.to_payload() for record in records}


def test_modules_off_leave_every_module_field_null_and_silent(
    nodes: Nodes, sensors: SensorNames, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        payload = map_endpoints(nodes, sensors)[0].to_payload()
    module_fields = [
        k for k in payload if k.startswith(("installed", "software", "comply", "vuln", "patch"))
    ]
    assert len(module_fields) == 30
    assert all(payload[key] is None for key in module_fields)
    assert "patch" not in caplog.text.casefold()
    assert "installedSoftware" not in caplog.text


def test_software_evidence_reaches_the_payload_with_camel_case_keys(
    cis_payloads: dict[str, dict[str, Any]],
) -> None:
    payload = cis_payloads["100001"]
    assert payload["installedSoftware"] == [
        {"name": "Example Browser", "version": "120.0"},
        {"name": "Office Suite", "version": "16.0"},
        {"name": "Torrent Client", "version": "3.1"},
    ]
    assert payload["installedSoftwareCount"] == 3
    assert payload["softwareGroups"] == [
        {"group": "unauthorized", "count": 1, "evaluated": 1, "items": ["Torrent Client 3.1"]}
    ]
    assert cis_payloads["100004"]["installedSoftware"] == []
    assert cis_payloads["100004"]["installedSoftwareCount"] == 0


def test_comply_and_vulnerability_evidence_reach_the_payload(
    cis_payloads: dict[str, dict[str, Any]],
) -> None:
    payload = cis_payloads["100001"]
    assert payload["complyStandards"] == [
        {"standard": "CIS", "standardVersion": "3.0.0", "profile": "Level 1"}
    ]
    assert (payload["complyFailCount"], payload["complyErrorCount"]) == (2, 1)
    assert payload["complyLastScan"] == "2026-12-07T02:00:00Z"
    assert payload["complyFailedRuleIds"] == [
        "rule_audit_process_creation",
        "rule_guest_account_disabled",
    ]
    assert payload["complyRuleGroups"] == [
        {
            "group": "logging",
            "count": 1,
            "evaluated": 1,
            "items": ["rule_audit_process_creation"],
        }
    ]
    assert payload["complyFindingCount"] == 4
    assert payload["complyStateCounts"] == [
        {"value": "fail", "count": 2},
        {"value": "pass", "count": 2},
    ]
    assert payload["vulnCriticalCount"] == 1
    assert payload["vulnFindingCount"] == 3
    assert payload["vulnOldestHighFirstFound"] == "2026-10-01T00:00:00Z"
    assert payload["vulnCriticalHighFindings"] == [
        {"cveId": "CVE-2026-0001", "severity": "critical", "firstFound": "2026-11-20T00:00:00Z"},
        {"cveId": "CVE-2026-0002", "severity": "high", "firstFound": "2026-10-01T00:00:00Z"},
    ]
    assert payload["vulnSeverityCounts"] == [
        {"value": "Critical", "count": 1},
        {"value": "High", "count": 1},
        {"value": "Medium", "count": 1},
    ]
    assert payload["vulnLastScan"] == "2026-12-06T00:00:00Z"


def test_empty_comply_findings_are_no_data_but_a_clean_vulnerability_list_is_zero(
    cis_payloads: dict[str, dict[str, Any]],
) -> None:
    payload = cis_payloads["100004"]
    assert payload["complyFindingCount"] is None
    assert payload["complyFailCount"] is None
    assert (payload["vulnFindingCount"], payload["vulnCriticalCount"]) == (0, 0)
    assert payload["vulnLastScan"] is None
    assert payload["vulnOldestCriticalFirstFound"] is None


def test_an_endpoint_missing_from_a_pass_is_null_and_reported_once(
    env: dict[str, str],
    tmp_path: Path,
    nodes: Nodes,
    load_fixture: Callable[[str], Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    config = load_tanium_config(cis_env(env, tmp_path))
    enrichment = enrichment_from_fixtures(load_fixture, config)
    with caplog.at_level(logging.WARNING):
        records = map_endpoints(nodes, config.sensors, config.skip_fields, enrichment)
    missing = {r.id: r.to_payload() for r in records}["100003"]
    assert missing["complyFailCount"] is None
    assert missing["vulnCriticalCount"] is None
    assert missing["installedSoftwareCount"] == 1
    assert "complyFindingCount: Tanium supplied no value on 2 of 4" in caplog.text
    assert "vulnFindingCount: Tanium supplied no value on 1 of 4" in caplog.text


def test_patch_sensor_text_is_parsed_strictly_and_raw_values_are_kept(
    cis_payloads: dict[str, dict[str, Any]],
) -> None:
    first = cis_payloads["100001"]
    assert first["patchApplicablePatchCount"] == ["3"]
    assert (first["patchApplicableCount"], first["patchHasAged"]) == (3, True)
    assert first["patchListCompliance"] == ["Compliant"]
    second = cis_payloads["100002"]
    assert (second["patchApplicableCount"], second["patchHasAged"]) == (0, False)
    assert (
        cis_payloads["100004"]["patchApplicableCount"],
        cis_payloads["100004"]["patchHasAged"],
    ) == (12, True)


def test_unavailable_patch_sensors_leave_raw_and_parsed_fields_null(
    cis_payloads: dict[str, dict[str, Any]],
) -> None:
    payload = cis_payloads["100003"]
    assert payload["patchApplicablePatchCount"] is None
    assert payload["patchApplicableCount"] is None
    assert payload["patchHasAged"] is None


def test_unparseable_patch_values_keep_the_raw_text_and_log_a_gap(
    env: dict[str, str], tmp_path: Path, nodes: Nodes, caplog: pytest.LogCaptureFixture
) -> None:
    config = load_tanium_config(cis_env(env, tmp_path, groups=False))
    nodes[0]["sensorReadings"]["columns"] += [
        {"name": PATCH_SENSORS[0], "values": ["Many"], "sensor": {"name": PATCH_SENSORS[0]}},
        {"name": PATCH_SENSORS[1], "values": ["Maybe"], "sensor": {"name": PATCH_SENSORS[1]}},
    ]
    with caplog.at_level(logging.WARNING):
        record = map_endpoints(nodes[:1], config.sensors, frozenset(), Enrichment(config.modules))[
            0
        ]
    payload = record.to_payload()
    assert payload["patchApplicablePatchCount"] == ["Many"]
    assert payload["patchApplicableCount"] is None
    assert payload["patchHasAged"] is None
    assert "patchApplicableCount: Tanium supplied no value" in caplog.text


def test_a_disabled_patch_sensor_is_reported_as_unconfigured_when_the_module_is_on(
    env: dict[str, str], tmp_path: Path, nodes: Nodes, caplog: pytest.LogCaptureFixture
) -> None:
    cis_env(env, tmp_path, groups=False)
    env["TANIUM_SENSOR_PATCH_COMPLIANCE"] = ""
    config = load_tanium_config(env)
    with caplog.at_level(logging.WARNING):
        map_endpoints(nodes, config.sensors, frozenset(), Enrichment(config.modules))
    assert "patchListCompliance: no Tanium source configured" in caplog.text


def test_building_a_payload_does_not_copy_the_large_lists(
    env: dict[str, str], tmp_path: Path, nodes: Nodes, load_fixture: Callable[[str], Any]
) -> None:
    config = load_tanium_config(cis_env(env, tmp_path))
    enrichment = enrichment_from_fixtures(load_fixture, config)
    record = map_endpoints(nodes, config.sensors, config.skip_fields, enrichment)[0]
    payload = record.to_payload()
    assert payload["installedSoftware"] is record.software.installed_software
    assert payload["complyFailedRuleIds"] is record.comply.comply_failed_rule_ids
