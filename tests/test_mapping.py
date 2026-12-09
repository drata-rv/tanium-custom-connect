import logging
from collections.abc import Callable
from typing import Any

import pytest

from tanium_drata.config import SensorNames, load_tanium_config
from tanium_drata.errors import MappingError
from tanium_drata.mapping import map_endpoints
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
