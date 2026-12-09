import json
import statistics
from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from typing import Any

from tanium_drata.config import TaniumConfig
from tanium_drata.errors import ConnectorError, MappingError, TaniumError
from tanium_drata.queries import (
    PassSpec,
    build_query,
    endpoints_query,
    findings_pass,
    readings_selection,
    software_pass,
)
from tanium_drata.reducers import parse_timestamp
from tanium_drata.tanium import TaniumClient

DEFAULT_SAMPLE = 25
MAX_SAMPLE = 200
MAX_DISTINCT = 20

TYPE_QUERY = (
    "query typeFields($name: String!) { __type(name: $name) { fields { name type { name kind "
    "ofType { name kind ofType { name kind ofType { name kind } } } } } } }"
)


def run_probe(client: TaniumClient, config: TaniumConfig, sample: int) -> dict[str, Any]:
    return {
        "sample": sample,
        "introspection": _introspect(client),
        "passes": {
            "base": _guarded(lambda: _probe_base(client, config, sample)),
            "software": _guarded(lambda: _probe_software(client, config, sample)),
            "findings": _guarded(lambda: _probe_findings(client, config, sample)),
        },
    }


def _guarded(probe: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    try:
        return probe()
    except ConnectorError as exc:
        return {"error": str(exc)}


def _probe_base(client: TaniumClient, config: TaniumConfig, sample: int) -> dict[str, Any]:
    spec = PassSpec("identity", build_query([], config.skip_fields), sample)
    nodes = client.sample_page(spec, sample)
    return {
        "endpoints": len(nodes),
        "bytesPerEndpoint": _sizes(nodes),
        "sensors": {
            name: _probe_sensor(client, name, sample) for name in config.sensors.configured()
        },
    }


def _probe_sensor(client: TaniumClient, sensor: str, sample: int) -> dict[str, Any]:
    return _guarded(lambda: _sensor_output(client, sensor, sample))


def _sensor_output(client: TaniumClient, sensor: str, sample: int) -> dict[str, Any]:
    selection = f"id\n        {readings_selection([sensor])}"
    spec = PassSpec("sensor", endpoints_query("endpointSensor", selection), sample, (sensor,))
    nodes = client.sample_page(spec, sample)
    columns = [
        column
        for node in nodes
        for column in ((node.get("sensorReadings") or {}).get("columns") or [])
        if (column.get("sensor") or {}).get("name") == sensor
    ]
    values = [value for column in columns for value in column.get("values") or []]
    return {
        "columnNames": _distinct(column.get("name") for column in columns),
        "sampleValues": _distinct(values),
    }


def _probe_software(client: TaniumClient, config: TaniumConfig, sample: int) -> dict[str, Any]:
    nodes = client.sample_page(software_pass(config), sample)
    rows = [row for node in nodes for row in node.get("installedApplications") or []]
    return {
        "endpoints": len(nodes),
        "applicationsPerEndpoint": _spread(
            [len(node.get("installedApplications") or []) for node in nodes]
        ),
        "fieldTypes": _types(rows),
        "bytesPerEndpoint": _sizes(nodes),
    }


def _probe_findings(client: TaniumClient, config: TaniumConfig, sample: int) -> dict[str, Any]:
    spec = findings_pass(config)
    nodes = client.sample_page(spec, sample)
    compliance = [row for node in nodes for row in _rows(node, "complianceFindings")]
    cves = [row for node in nodes for row in _rows(node, "cveFindings")]
    f = config.findings.fields
    return {
        "endpoints": len(nodes),
        "bytesPerEndpoint": _sizes(nodes),
        "complianceFindings": {
            "perEndpoint": _spread([len(_rows(node, "complianceFindings")) for node in nodes]),
            "fieldTypes": _types(compliance),
            "values": {
                key: _distinct(_value(row, f[key]) for row in compliance)
                for key in ("state", "category", "standard", "standardVersion", "profile")
                if f[key]
            },
            "scanDates": _dates(_value(row, f["complianceScanDate"]) for row in compliance),
            "distinctRuleIds": len(
                _distinct((_value(row, f["ruleId"]) for row in compliance), 10**9)
            ),
        },
        "cveFindings": {
            "perEndpoint": _spread([len(_rows(node, "cveFindings")) for node in nodes]),
            "fieldTypes": _types(cves),
            "values": {"severity": _distinct(_value(row, f["severity"]) for row in cves)},
            "scanDates": _dates(_value(row, f["cveScanDate"]) for row in cves),
            "firstFoundDates": _dates(_value(row, f["cveFirstFound"]) for row in cves),
        },
        "filterOnState": _filter_check(client, config, spec, sample),
    }


def _value(row: Mapping[str, Any], key: str | None) -> Any:
    return row.get(key) if key else None


def _rows(node: Mapping[str, Any], key: str) -> list[dict[str, Any]]:
    container = node.get("compliance") or {}
    return [row for row in container.get(key) or [] if isinstance(row, dict)]


def _filter_check(
    client: TaniumClient, config: TaniumConfig, spec: PassSpec, sample: int
) -> dict[str, Any]:
    state = config.findings.fields["state"]
    wanted = config.findings.fail_state
    selector = (
        f"complianceFindings(filter: {{path: {json.dumps(state)}, value: {json.dumps(wanted)}}}) {{"
    )
    query = spec.query.replace("complianceFindings {", selector)
    try:
        nodes = client.sample_page(replace(spec, query=query), sample)
    except ConnectorError as exc:
        return {"works": False, "error": str(exc)}
    rows = [row for node in nodes for row in _rows(node, "complianceFindings")]
    every = all(str(_value(row, state)).casefold() == wanted.casefold() for row in rows)
    return {"works": True, "everyRowMatches": every if rows else None, "rows": len(rows)}


def _introspect(client: TaniumClient) -> dict[str, Any]:
    try:
        endpoint = _type_fields(client, "Endpoint")
        if not endpoint:
            return {"unavailable": "Endpoint type not found by introspection"}
        found: dict[str, Any] = {"Endpoint": endpoint}
        compliance = endpoint.get("compliance")
        for type_name in (compliance, endpoint.get("installedApplications")):
            if type_name:
                found[type_name] = _type_fields(client, type_name)
        for type_name in _child_types(client, compliance):
            found[type_name] = _type_fields(client, type_name)
    except ConnectorError as exc:
        return {"unavailable": str(exc)}
    return found


def _child_types(client: TaniumClient, compliance: str | None) -> list[str]:
    if not compliance:
        return []
    fields = _type_fields(client, compliance)
    return [name for key in ("complianceFindings", "cveFindings") if (name := fields.get(key))]


def _type_fields(client: TaniumClient, name: str) -> dict[str, str | None]:
    body = client.query(TYPE_QUERY, {"name": name})
    data = body.get("data")
    described = data.get("__type") if isinstance(data, dict) else None
    if not isinstance(described, dict):
        errors = body.get("errors") or [{"message": "no introspection data"}]
        raise TaniumError(f"introspection unavailable: {errors[0].get('message')}")
    return {field["name"]: _base_type(field.get("type")) for field in described.get("fields") or []}


def _base_type(type_node: Any) -> str | None:
    while isinstance(type_node, dict):
        if type_node.get("name"):
            return str(type_node["name"])
        type_node = type_node.get("ofType")
    return None


def _types(rows: list[dict[str, Any]]) -> dict[str, list[str]]:
    seen: dict[str, set[str]] = {}
    for row in rows:
        for key, value in row.items():
            seen.setdefault(key, set()).add(type(value).__name__)
    return {key: sorted(names) for key, names in sorted(seen.items())}


def _dates(values: Iterable[Any]) -> dict[str, Any]:
    texts = [str(value) for value in values if value is not None]
    parsed: list[tuple[Any, str]] = []
    unparsed: set[str] = set()
    for text in texts:
        try:
            parsed.append((parse_timestamp(text, "probe"), text))
        except MappingError:
            unparsed.add(text)
    return {
        "count": len(texts),
        "oldest": min(parsed)[1] if parsed else None,
        "newest": max(parsed)[1] if parsed else None,
        "unparsed": sorted(unparsed)[:5],
    }


def _distinct(values: Iterable[Any], limit: int = MAX_DISTINCT) -> list[str]:
    found = sorted({str(value) for value in values if value is not None})
    return found[:limit]


def _spread(counts: list[int]) -> dict[str, float]:
    if not counts:
        return {"min": 0, "median": 0, "max": 0}
    return {"min": min(counts), "median": statistics.median(counts), "max": max(counts)}


def _sizes(nodes: list[dict[str, Any]]) -> dict[str, float]:
    return _spread([len(json.dumps(node).encode()) for node in nodes])
