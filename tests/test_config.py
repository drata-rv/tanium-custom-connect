from pathlib import Path

import pytest

from tanium_drata.config import (
    OPTIONAL_FIELD_GROUPS,
    SENSOR_FIELD_NAMES,
    load_drata_config,
    load_drata_target,
    load_tanium_config,
)
from tanium_drata.errors import ConfigError


def test_tanium_defaults(env: dict[str, str]) -> None:
    config = load_tanium_config(env)
    assert config.url == "https://example-api.cloud.tanium.com"
    assert config.page_size == 100
    assert config.sensors.disk_encryption == "Storage Encryption Status"
    assert config.sensors.screen_lock_timeout is None
    assert config.sensors.auto_update is None


def test_tanium_sensor_overrides_and_gap_sensors(env: dict[str, str]) -> None:
    env["TANIUM_SENSOR_AUTO_UPDATE"] = "Example Auto Update Policy"
    env["TANIUM_SENSOR_FIREWALL"] = "Example Firewall"
    sensors = load_tanium_config(env).sensors
    assert sensors.auto_update == "Example Auto Update Policy"
    assert sensors.firewall == "Example Firewall"
    assert "Example Auto Update Policy" in sensors.configured()


def test_missing_variables_are_all_named(env: dict[str, str]) -> None:
    del env["TANIUM_URL"]
    del env["TANIUM_API_TOKEN"]
    with pytest.raises(ConfigError, match="TANIUM_URL, TANIUM_API_TOKEN"):
        load_tanium_config(env)


@pytest.mark.parametrize(
    "url",
    [
        "http://example-api.cloud.tanium.com",
        "https://example-api.cloud.tanium.com/plugin/products/gateway/graphql",
        "example-api.cloud.tanium.com",
        "https://user:pass@example-api.cloud.tanium.com",
    ],
)
def test_tanium_url_must_be_https_origin(env: dict[str, str], url: str) -> None:
    env["TANIUM_URL"] = url
    with pytest.raises(ConfigError, match="TANIUM_URL"):
        load_tanium_config(env)


@pytest.mark.parametrize("size", ["0", "5001", "many", "-1"])
def test_page_size_bounds(env: dict[str, str], size: str) -> None:
    env["TANIUM_PAGE_SIZE"] = size
    with pytest.raises(ConfigError, match="TANIUM_PAGE_SIZE"):
        load_tanium_config(env)


def test_page_size_accepts_documented_maximum(env: dict[str, str]) -> None:
    env["TANIUM_PAGE_SIZE"] = "5000"
    assert load_tanium_config(env).page_size == 5000


def test_secrets_stay_out_of_repr(env: dict[str, str]) -> None:
    assert "token-test-0001" not in repr(load_tanium_config(env))
    assert "test-drata-key" not in repr(load_drata_config(env))


def test_drata_defaults_to_us_host(env: dict[str, str]) -> None:
    assert load_drata_config(env).base_url == "https://public-api.drata.com"


def test_drata_region_host_is_accepted(env: dict[str, str]) -> None:
    env["DRATA_BASE_URL"] = "https://public-api.eu.drata.com/"
    assert load_drata_config(env).base_url == "https://public-api.eu.drata.com"


def test_drata_base_url_rejects_api_path(env: dict[str, str]) -> None:
    env["DRATA_BASE_URL"] = "https://public-api.drata.com/public/v2"
    with pytest.raises(ConfigError, match="DRATA_BASE_URL"):
        load_drata_config(env)


def test_connection_id_must_be_numeric(env: dict[str, str]) -> None:
    env["DRATA_CONNECTION_ID"] = "My Connection"
    with pytest.raises(ConfigError, match="numeric"):
        load_drata_config(env)


def test_target_requires_resource_and_hash(env: dict[str, str]) -> None:
    del env["DRATA_RESOURCE_ID"]
    with pytest.raises(ConfigError, match="DRATA_RESOURCE_ID"):
        load_drata_target(env)


def test_target_hash_must_be_sha256_hex(env: dict[str, str]) -> None:
    env["DRATA_EXPECTED_SCHEMA_HASH"] = "not-a-hash"
    with pytest.raises(ConfigError, match="bootstrap"):
        load_drata_target(env)


def test_target_normalises_hash_case(env: dict[str, str]) -> None:
    env["DRATA_EXPECTED_SCHEMA_HASH"] = "AB" * 32
    assert load_drata_target(env).expected_schema_hash == "ab" * 32


def test_skip_and_allow_empty_lists_default_to_empty(env: dict[str, str]) -> None:
    config = load_tanium_config(env)
    assert config.skip_fields == frozenset()
    assert config.allow_empty_fields == frozenset()


def test_skip_and_allow_empty_lists_are_parsed(env: dict[str, str]) -> None:
    env["TANIUM_SKIP_FIELDS"] = " sentinel, isEncrypted ,"
    env["TANIUM_ALLOW_EMPTY_FIELDS"] = "antivirusRegistered"
    config = load_tanium_config(env)
    assert config.skip_fields == {"sentinel", "isEncrypted"}
    assert config.allow_empty_fields == {"antivirusRegistered"}


@pytest.mark.parametrize(
    ("variable", "value"),
    [("TANIUM_SKIP_FIELDS", "serialNumber"), ("TANIUM_ALLOW_EMPTY_FIELDS", "serialNumber")],
)
def test_unknown_names_in_lists_are_rejected(
    env: dict[str, str], variable: str, value: str
) -> None:
    env[variable] = value
    with pytest.raises(ConfigError, match=variable):
        load_tanium_config(env)


def test_sensor_field_names_follow_the_sensor_settings(env: dict[str, str]) -> None:
    sensors = load_tanium_config(env).sensors
    assert tuple(sensors.by_field()) == SENSOR_FIELD_NAMES
    assert sensors.by_field()["diskEncryptionStatus"] == "Storage Encryption Status"
    assert {"isEncrypted", "primaryUser", "sentinel"} == OPTIONAL_FIELD_GROUPS


def test_allow_empty_accepts_sensor_fields_and_optional_groups(env: dict[str, str]) -> None:
    env["TANIUM_ALLOW_EMPTY_FIELDS"] = "firewallStatus,sentinel,isEncrypted,primaryUser"
    assert len(load_tanium_config(env).allow_empty_fields) == 4


def test_an_empty_setting_disables_a_defaulted_sensor(env: dict[str, str]) -> None:
    env["TANIUM_SENSOR_ANTIVIRUS"] = ""
    env["TANIUM_SENSOR_FIREWALL"] = "   "
    sensors = load_tanium_config(env).sensors
    assert sensors.antivirus is None
    assert sensors.firewall is None
    assert sensors.disk_encryption == "Storage Encryption Status"


@pytest.mark.parametrize("variable", ["TANIUM_API_TOKEN", "DRATA_API_KEY"])
@pytest.mark.parametrize("secret", ["token\u2019s", "line\nbreak", "tab\tchar"])
def test_secrets_that_cannot_go_in_a_header_are_rejected(
    env: dict[str, str], variable: str, secret: str
) -> None:
    env[variable] = secret
    loader = load_tanium_config if variable.startswith("TANIUM") else load_drata_config
    with pytest.raises(ConfigError, match=variable):
        loader(env)


@pytest.mark.parametrize(
    "url",
    [
        "https://[::1",
        "https://a.example.com:abc",
        "https://a.example.com:0",
        "https://a b.example.com",
        "https://a.example.com?x=1",
        "https://a.example.com/#frag",
        "https://",
    ],
)
def test_malformed_origins_are_config_errors(env: dict[str, str], url: str) -> None:
    env["TANIUM_URL"] = url
    with pytest.raises(ConfigError, match="TANIUM_URL"):
        load_tanium_config(env)


def test_origin_keeps_an_explicit_port(env: dict[str, str]) -> None:
    env["TANIUM_URL"] = "https://tanium.example.com:8443/"
    assert load_tanium_config(env).url == "https://tanium.example.com:8443"


def test_modules_default_to_none_and_parse_a_list(env: dict[str, str]) -> None:
    assert load_tanium_config(env).modules == frozenset()
    env["TANIUM_MODULES"] = " software, patch ,"
    assert load_tanium_config(env).modules == {"software", "patch"}


def test_unknown_module_is_rejected(env: dict[str, str]) -> None:
    env["TANIUM_MODULES"] = "software,quantum"
    with pytest.raises(ConfigError, match="TANIUM_MODULES"):
        load_tanium_config(env)


def test_patch_sensors_are_off_unless_the_patch_module_is_on(env: dict[str, str]) -> None:
    sensors = load_tanium_config(env).sensors
    assert (sensors.patch_count, sensors.patch_aged, sensors.patch_compliance) == (None,) * 3
    env["TANIUM_MODULES"] = "patch"
    sensors = load_tanium_config(env).sensors
    assert sensors.patch_count == "Patch - Applicable Patch Count"
    assert sensors.patch_aged == "Patch - Has Aged Applicable Patches"
    assert sensors.patch_compliance == "Patch - Patch List Compliance"


def test_a_patch_sensor_can_be_switched_off_with_an_empty_value(env: dict[str, str]) -> None:
    env["TANIUM_MODULES"] = "patch"
    env["TANIUM_SENSOR_PATCH_COMPLIANCE"] = ""
    assert load_tanium_config(env).sensors.patch_compliance is None


def test_pass_page_sizes_have_defaults_and_bounds(env: dict[str, str]) -> None:
    config = load_tanium_config(env)
    assert (config.page_size, config.software_page_size, config.comply_page_size) == (100, 50, 25)
    env["TANIUM_COMPLY_PAGE_SIZE"] = "5001"
    with pytest.raises(ConfigError, match="TANIUM_COMPLY_PAGE_SIZE"):
        load_tanium_config(env)
    env["TANIUM_COMPLY_PAGE_SIZE"] = "10"
    env["TANIUM_SOFTWARE_PAGE_SIZE"] = "0"
    with pytest.raises(ConfigError, match="TANIUM_SOFTWARE_PAGE_SIZE"):
        load_tanium_config(env)


def test_finding_settings_default_and_override(env: dict[str, str]) -> None:
    findings = load_tanium_config(env).findings
    assert findings.fields["state"] == "state"
    assert findings.fields["cveFirstFound"] == "absoluteFirstFoundDate"
    assert (findings.fail_state, findings.error_category) == ("fail", "Error")
    env["TANIUM_FINDING_FIELDS"] = '{"cveFirstFound": "absoluteFirstfoundDate"}'
    env["TANIUM_COMPLY_FAIL_STATE"] = "Failed"
    env["TANIUM_COMPLY_ERROR_CATEGORY"] = "ScanError"
    findings = load_tanium_config(env).findings
    assert findings.fields["cveFirstFound"] == "absoluteFirstfoundDate"
    assert findings.fields["ruleId"] == "ruleId"
    assert (findings.fail_state, findings.error_category) == ("Failed", "ScanError")


@pytest.mark.parametrize(
    "value",
    [
        "{not json",
        "[]",
        '{"unknown": "x"}',
        '{"state": "state } evil {"}',
        '{"state": ""}',
        '{"state": 5}',
        '{"state": "1bad"}',
    ],
)
def test_bad_finding_field_settings_are_rejected(env: dict[str, str], value: str) -> None:
    env["TANIUM_FINDING_FIELDS"] = value
    with pytest.raises(ConfigError, match="TANIUM_FINDING_FIELDS"):
        load_tanium_config(env)


def test_group_files_load_when_their_module_is_on(env: dict[str, str], tmp_path: Path) -> None:
    software = tmp_path / "software.json"
    rules = tmp_path / "rules.json"
    software.write_text('{"unauthorized": ["^game"]}')
    rules.write_text('{"default_accounts": ["guest"]}')
    env.update(
        TANIUM_MODULES="software,comply",
        TANIUM_SOFTWARE_GROUPS_FILE=str(software),
        TANIUM_RULE_GROUPS_FILE=str(rules),
    )
    config = load_tanium_config(env)
    assert config.software_groups is not None
    assert config.rule_groups is not None


@pytest.mark.parametrize(
    ("variable", "module"),
    [("TANIUM_SOFTWARE_GROUPS_FILE", "software"), ("TANIUM_RULE_GROUPS_FILE", "comply")],
)
def test_group_files_need_their_module(
    env: dict[str, str], tmp_path: Path, variable: str, module: str
) -> None:
    path = tmp_path / "groups.json"
    path.write_text('{"g": ["x"]}')
    env[variable] = str(path)
    with pytest.raises(ConfigError, match=f"{module} module"):
        load_tanium_config(env)


def test_allow_empty_accepts_module_fields(env: dict[str, str]) -> None:
    env["TANIUM_ALLOW_EMPTY_FIELDS"] = "complyLastScan,patchHasAged,installedSoftwareCount"
    assert len(load_tanium_config(env).allow_empty_fields) == 3


def test_optional_finding_fields_can_be_omitted_with_null(env: dict[str, str]) -> None:
    env["TANIUM_FINDING_FIELDS"] = '{"profile": null, "category": null}'
    fields = load_tanium_config(env).findings.fields
    assert fields["profile"] is None
    assert fields["category"] is None
    assert fields["state"] == "state"


@pytest.mark.parametrize("name", ["state", "ruleId", "severity"])
def test_required_finding_fields_cannot_be_omitted(env: dict[str, str], name: str) -> None:
    env["TANIUM_FINDING_FIELDS"] = f'{{"{name}": null}}'
    with pytest.raises(ConfigError, match="cannot omit"):
        load_tanium_config(env)


def test_endpoint_level_scan_fields_are_off_by_default_and_can_be_named(
    env: dict[str, str],
) -> None:
    fields = load_tanium_config(env).findings.fields
    assert fields["endpointComplianceScan"] is None
    assert fields["endpointVulnerabilityScan"] is None
    env["TANIUM_FINDING_FIELDS"] = '{"endpointVulnerabilityScan": "lastVulnScan"}'
    assert load_tanium_config(env).findings.fields["endpointVulnerabilityScan"] == "lastVulnScan"
