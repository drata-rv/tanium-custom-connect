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
