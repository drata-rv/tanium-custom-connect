import json
from collections.abc import Mapping
from dataclasses import dataclass

from tanium_drata.config import TaniumConfig

BASE_FIELDS = """
        id
        computerID
        name
        domainName
        serialNumber
        systemUUID
        manufacturer
        model
        chassisType
        isVirtual
        ipAddress
        macAddresses
        eidFirstSeen
        eidLastSeen
        lastLoggedInUser
        os { name platform generation }
"""

# Availability of these varies by tenant, so each one can be skipped by name.
OPTIONAL_FIELDS = {
    "isEncrypted": "isEncrypted",
    "primaryUser": "primaryUser { name email }",
    "sentinel": (
        "sentinel { windowsDefender { installed antivirusEnabled antiSpywareEnabled healthy "
        "antivirusSignatureUpdateAge clientVersion processEnabled quickScanAge } }"
    ),
}

COMPLIANCE_KEYS = (
    "standard",
    "standardVersion",
    "profile",
    "ruleId",
    "state",
    "category",
    "complianceScanDate",
)
VULNERABILITY_KEYS = ("cveId", "severity", "cveScanDate", "cveFirstFound")


@dataclass(frozen=True)
class PassSpec:
    name: str
    query: str
    page_size: int
    sensors: tuple[str, ...] = ()
    field_hint: str = ""


def endpoints_query(operation: str, selection: str) -> str:
    return f"""
query {operation}($first: Int, $after: Cursor) {{
  endpoints(first: $first, after: $after) {{
    edges {{
      node {{
{selection}
      }}
    }}
    pageInfo {{ hasNextPage endCursor }}
  }}
}}
"""


def readings_selection(sensor_names: list[str]) -> str:
    if not sensor_names:
        return ""
    selectors = ", ".join("{name: " + json.dumps(name) + "}" for name in sensor_names)
    return (
        "sensorReadings(sensors: [" + selectors + "]) { columns { name values sensor { name } } }"
    )


def build_query(sensor_names: list[str], skip_fields: frozenset[str] = frozenset()) -> str:
    optional = "\n        ".join(
        selection for name, selection in OPTIONAL_FIELDS.items() if name not in skip_fields
    )
    readings = readings_selection(sensor_names)
    return endpoints_query(
        "endpointInventory", f"{BASE_FIELDS}\n        {optional}\n        {readings}"
    )


def software_query() -> str:
    return endpoints_query("endpointSoftware", "id\n        installedApplications { name version }")


def findings_query(modules: frozenset[str], fields: Mapping[str, str | None]) -> str:
    parts = []
    if "comply" in modules:
        parts.append(_selection("complianceFindings", COMPLIANCE_KEYS, fields))
        parts += _endpoint_fields("endpointComplianceScan", fields)
    if "vulnerabilities" in modules:
        parts.append(_selection("cveFindings", VULNERABILITY_KEYS, fields))
        parts += _endpoint_fields("endpointVulnerabilityScan", fields)
    return endpoints_query("endpointFindings", "id\n        compliance { " + " ".join(parts) + " }")


def _endpoint_fields(key: str, fields: Mapping[str, str | None]) -> list[str]:
    return [name] if (name := fields[key]) else []


def _selection(name: str, keys: tuple[str, ...], fields: Mapping[str, str | None]) -> str:
    names = list(dict.fromkeys(field for key in keys if (field := fields[key])))
    return f"{name} {{ {' '.join(names)} }}"


def base_pass(config: TaniumConfig) -> PassSpec:
    sensors = config.sensors.configured()
    return PassSpec(
        name="base",
        query=build_query(sensors, config.skip_fields),
        page_size=config.page_size,
        sensors=tuple(sensors),
        field_hint="try TANIUM_SKIP_FIELDS",
    )


def software_pass(config: TaniumConfig) -> PassSpec:
    return PassSpec("software", software_query(), config.software_page_size)


def findings_pass(config: TaniumConfig) -> PassSpec:
    return PassSpec(
        name="findings",
        query=findings_query(config.modules, config.findings.fields),
        page_size=config.comply_page_size,
        field_hint="rename it, or set it to null to omit an optional one, in TANIUM_FINDING_FIELDS",
    )
