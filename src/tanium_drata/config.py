import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlparse

from tanium_drata.errors import ConfigError

DEFAULT_PAGE_SIZE = 100
MAX_PAGE_SIZE = 5000
DEFAULT_DRATA_URL = "https://public-api.drata.com"

# Defaults are the sensor names Tanium documents; a tenant may lack or rename them.
SENSOR_ENV_DEFAULTS: Mapping[str, str | None] = {
    "TANIUM_SENSOR_DISK_ENCRYPTION": "Storage Encryption Status",
    "TANIUM_SENSOR_FIREWALL": "Firewall Status",
    "TANIUM_SENSOR_SCREEN_SAVER": "Screen Saver Active",
    "TANIUM_SENSOR_ANTIVIRUS": "Windows Security Center Registered Antivirus Software",
    "TANIUM_SENSOR_SCREEN_LOCK_TIMEOUT": None,
    "TANIUM_SENSOR_AUTO_UPDATE": None,
}


SENSOR_FIELD_NAMES = (
    "diskEncryptionStatus",
    "firewallStatus",
    "screenSaverActive",
    "antivirusRegistered",
    "screenLockTimeout",
    "osAutoUpdate",
)
OPTIONAL_FIELD_GROUPS = frozenset({"isEncrypted", "primaryUser", "sentinel"})


@dataclass(frozen=True)
class SensorNames:
    disk_encryption: str | None
    firewall: str | None
    screen_saver: str | None
    antivirus: str | None
    screen_lock_timeout: str | None
    auto_update: str | None

    def by_field(self) -> dict[str, str | None]:
        names = (
            self.disk_encryption,
            self.firewall,
            self.screen_saver,
            self.antivirus,
            self.screen_lock_timeout,
            self.auto_update,
        )
        return dict(zip(SENSOR_FIELD_NAMES, names, strict=True))

    def configured(self) -> list[str]:
        return [name for name in self.by_field().values() if name]


@dataclass(frozen=True)
class TaniumConfig:
    url: str
    api_token: str = field(repr=False)
    page_size: int
    sensors: SensorNames
    skip_fields: frozenset[str]
    allow_empty_fields: frozenset[str]


@dataclass(frozen=True)
class DrataConfig:
    base_url: str
    api_key: str = field(repr=False)
    connection_id: str


@dataclass(frozen=True)
class DrataTarget:
    resource_id: str
    expected_schema_hash: str


def load_tanium_config(env: Mapping[str, str]) -> TaniumConfig:
    values = _require(env, ["TANIUM_URL", "TANIUM_API_TOKEN"])
    return TaniumConfig(
        url=_origin(values["TANIUM_URL"], "TANIUM_URL"),
        api_token=_header_safe(values["TANIUM_API_TOKEN"], "TANIUM_API_TOKEN"),
        page_size=_page_size(env.get("TANIUM_PAGE_SIZE")),
        sensors=_sensor_names(env),
        skip_fields=_name_set(
            env.get("TANIUM_SKIP_FIELDS"), OPTIONAL_FIELD_GROUPS, "TANIUM_SKIP_FIELDS"
        ),
        allow_empty_fields=_name_set(
            env.get("TANIUM_ALLOW_EMPTY_FIELDS"),
            frozenset(SENSOR_FIELD_NAMES) | OPTIONAL_FIELD_GROUPS,
            "TANIUM_ALLOW_EMPTY_FIELDS",
        ),
    )


def load_drata_config(env: Mapping[str, str]) -> DrataConfig:
    values = _require(env, ["DRATA_API_KEY", "DRATA_CONNECTION_ID"])
    return DrataConfig(
        base_url=_origin(env.get("DRATA_BASE_URL") or DEFAULT_DRATA_URL, "DRATA_BASE_URL"),
        api_key=_header_safe(values["DRATA_API_KEY"], "DRATA_API_KEY"),
        connection_id=_numeric_id(values["DRATA_CONNECTION_ID"], "DRATA_CONNECTION_ID"),
    )


def load_drata_target(env: Mapping[str, str]) -> DrataTarget:
    values = _require(env, ["DRATA_RESOURCE_ID", "DRATA_EXPECTED_SCHEMA_HASH"])
    expected = values["DRATA_EXPECTED_SCHEMA_HASH"].lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ConfigError("DRATA_EXPECTED_SCHEMA_HASH must be 64 hex characters; run bootstrap")
    return DrataTarget(
        resource_id=_numeric_id(values["DRATA_RESOURCE_ID"], "DRATA_RESOURCE_ID"),
        expected_schema_hash=expected,
    )


def _require(env: Mapping[str, str], names: list[str]) -> dict[str, str]:
    missing = [name for name in names if not env.get(name, "").strip()]
    if missing:
        raise ConfigError(f"missing environment variables: {', '.join(missing)}")
    return {name: env[name].strip() for name in names}


def _origin(value: str, name: str) -> str:
    origin = _parse_origin(value.strip())
    if origin is None:
        raise ConfigError(f"{name} must be an https origin without a path, got {value!r}")
    return origin


def _parse_origin(value: str) -> str | None:
    try:
        parsed = urlparse(value)
        port = parsed.port
    except ValueError:
        return None
    host_ok = re.fullmatch(r"[A-Za-z0-9.-]+", parsed.hostname or "") is not None
    port_ok = port is None or port > 0
    plain = parsed.scheme == "https" and "@" not in parsed.netloc
    bare = parsed.path in ("", "/") and not parsed.query and not parsed.fragment
    return f"https://{parsed.netloc}" if host_ok and port_ok and plain and bare else None


def _header_safe(value: str, name: str) -> str:
    if not (value.isascii() and value.isprintable()):
        raise ConfigError(
            f"{name} has characters that cannot go in an HTTP header (a pasted smart quote?)"
        )
    return value


def _name_set(raw: str | None, allowed: frozenset[str], variable: str) -> frozenset[str]:
    names = frozenset(part.strip() for part in (raw or "").split(",") if part.strip())
    unknown = sorted(names - allowed)
    if unknown:
        raise ConfigError(f"{variable} has unknown names {unknown}; allowed: {sorted(allowed)}")
    return names


def _numeric_id(value: str, name: str) -> str:
    if not value.isdigit():
        raise ConfigError(f"{name} must be the numeric ID, got {value!r}")
    return value


def _page_size(raw: str | None) -> int:
    if not raw:
        return DEFAULT_PAGE_SIZE
    if not raw.isdigit() or not 1 <= int(raw) <= MAX_PAGE_SIZE:
        raise ConfigError(f"TANIUM_PAGE_SIZE must be between 1 and {MAX_PAGE_SIZE}, got {raw!r}")
    return int(raw)


def _sensor_setting(raw: str | None, default: str | None) -> str | None:
    if raw is None:
        return default
    return raw.strip() or None


def _sensor_names(env: Mapping[str, str]) -> SensorNames:
    resolved = {
        name: _sensor_setting(env.get(name), default)
        for name, default in SENSOR_ENV_DEFAULTS.items()
    }
    return SensorNames(
        disk_encryption=resolved["TANIUM_SENSOR_DISK_ENCRYPTION"],
        firewall=resolved["TANIUM_SENSOR_FIREWALL"],
        screen_saver=resolved["TANIUM_SENSOR_SCREEN_SAVER"],
        antivirus=resolved["TANIUM_SENSOR_ANTIVIRUS"],
        screen_lock_timeout=resolved["TANIUM_SENSOR_SCREEN_LOCK_TIMEOUT"],
        auto_update=resolved["TANIUM_SENSOR_AUTO_UPDATE"],
    )
