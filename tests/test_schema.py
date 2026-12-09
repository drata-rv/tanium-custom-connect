import copy
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft7Validator

from gateway import PATCH_SENSORS, PATCH_VALUES, enrichment_from_fixtures
from tanium_drata.config import load_tanium_config
from tanium_drata.errors import SchemaMismatchError
from tanium_drata.mapping import map_endpoints
from tanium_drata.payload import DEFAULT_SCHEMA_PATH, load_schema, validate_payloads

FIXTURE_PAGES = [
    "tanium_endpoints_page1.json",
    "tanium_endpoints_page2_last.json",
    "tanium_endpoints_partial_error.json",
]
KEYWORDS_DRATA_DOCUMENTS = {"type", "properties", "required", "additionalProperties", "items"}


@pytest.fixture(scope="module")
def schema() -> dict[str, Any]:
    return load_schema(DEFAULT_SCHEMA_PATH)


@pytest.fixture
def payloads(load_fixture: Callable[[str], Any], env: dict[str, str]) -> list[dict[str, Any]]:
    nodes = [
        edge["node"]
        for name in FIXTURE_PAGES
        for edge in load_fixture(name)["data"]["endpoints"]["edges"]
    ]
    records = map_endpoints(nodes, load_tanium_config(env).sensors)
    return [record.to_payload() for record in records]


def objects(schema: dict[str, Any], path: str = "root") -> list[tuple[str, dict[str, Any]]]:
    found = [(path, schema)] if schema.get("type") == "object" else []
    for key, child in schema.get("properties", {}).items():
        found += objects(child, f"{path}.{key}")
    return found


def shape(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: shape(item) for key, item in value.items()}
    return None


def schema_shape(schema: dict[str, Any]) -> Any:
    if schema.get("type") != "object":
        return None
    return {key: schema_shape(child) for key, child in schema["properties"].items()}


def test_schema_is_valid_draft_07(schema: dict[str, Any]) -> None:
    Draft7Validator.check_schema(schema)


def test_every_fixture_record_validates(
    schema: dict[str, Any], payloads: list[dict[str, Any]]
) -> None:
    assert len(payloads) == 5
    validate_payloads(payloads, schema)


def test_schema_properties_match_mapper_output_exactly(
    schema: dict[str, Any], payloads: list[dict[str, Any]]
) -> None:
    for payload in payloads:
        assert shape(payload) == schema_shape(schema)


def test_id_and_display_name_are_top_level_strings(schema: dict[str, Any]) -> None:
    assert schema["properties"]["id"] == {"type": "string"}
    assert schema["properties"]["name"] == {"type": "string"}


def test_root_and_nested_objects_set_both_flags_explicitly(schema: dict[str, Any]) -> None:
    for path, node in objects(schema):
        assert node["additionalProperties"] is True, path
        assert node["required"] == list(node["properties"]), path


def test_schema_uses_only_keywords_drata_documents(schema: dict[str, Any]) -> None:
    def keywords(node: Any) -> set[str]:
        if not isinstance(node, dict):
            return set()
        found = set(node) - {"properties"}
        for child in node.get("properties", {}).values():
            found |= keywords(child)
        found |= keywords(node.get("items"))
        return found

    assert keywords(schema) <= KEYWORDS_DRATA_DOCUMENTS


def test_nullable_fields_are_type_unions(schema: dict[str, Any]) -> None:
    assert schema["properties"]["serialNumber"]["type"] == ["string", "null"]
    assert schema["properties"]["macAddresses"]["type"] == ["array", "null"]


def test_numeric_id_is_rejected(schema: dict[str, Any], payloads: list[dict[str, Any]]) -> None:
    broken = copy.deepcopy(payloads[0])
    broken["id"] = 100001
    with pytest.raises(SchemaMismatchError):
        validate_payloads([broken], schema)


def test_missing_key_is_rejected(schema: dict[str, Any], payloads: list[dict[str, Any]]) -> None:
    broken = copy.deepcopy(payloads[0])
    del broken["sentinel"]["windowsDefender"]["healthy"]
    with pytest.raises(SchemaMismatchError):
        validate_payloads([broken], schema)


def test_wrong_leaf_type_is_rejected(
    schema: dict[str, Any], payloads: list[dict[str, Any]]
) -> None:
    broken = copy.deepcopy(payloads[0])
    broken["isEncrypted"] = "yes"
    with pytest.raises(SchemaMismatchError):
        validate_payloads([broken], schema)


def test_unknown_extra_field_is_tolerated(
    schema: dict[str, Any], payloads: list[dict[str, Any]]
) -> None:
    extended = copy.deepcopy(payloads[0])
    extended["futureField"] = "kept"
    validate_payloads([extended], schema)


def populated_payload(
    env: dict[str, str], tmp_path: Path, load_fixture: Callable[[str], Any]
) -> dict[str, Any]:
    env["TANIUM_MODULES"] = "software,comply,vulnerabilities,patch"
    software = tmp_path / "software.json"
    rules = tmp_path / "rules.json"
    software.write_text('{"unauthorized": ["^torrent"]}')
    rules.write_text('{"logging": ["audit"]}')
    env["TANIUM_SOFTWARE_GROUPS_FILE"] = str(software)
    env["TANIUM_RULE_GROUPS_FILE"] = str(rules)
    config = load_tanium_config(env)
    node = load_fixture("tanium_endpoints_page1.json")["data"]["endpoints"]["edges"][0]["node"]
    node["sensorReadings"]["columns"] += [
        {"name": s, "values": v, "sensor": {"name": s}}
        for s, v in zip(PATCH_SENSORS, PATCH_VALUES["100001"], strict=True)
    ]
    enrichment = enrichment_from_fixtures(load_fixture, config)
    return map_endpoints([node], config.sensors, config.skip_fields, enrichment)[0].to_payload()


def test_a_record_with_every_module_populated_validates_and_has_exactly_the_schema_keys(
    schema: dict[str, Any], env: dict[str, str], tmp_path: Path, load_fixture: Callable[[str], Any]
) -> None:
    payload = populated_payload(env, tmp_path, load_fixture)
    assert set(payload) == set(schema["properties"])
    assert payload["softwareGroups"] and payload["complyRuleGroups"]
    assert payload["patchApplicableCount"] == 3
    validate_payloads([payload], schema)


def test_array_item_objects_also_set_both_flags_explicitly(schema: dict[str, Any]) -> None:
    items = [
        (name, prop["items"])
        for name, prop in schema["properties"].items()
        if isinstance(prop.get("items"), dict) and prop["items"].get("type") == "object"
    ]
    assert {name for name, _ in items} == {
        "installedSoftware",
        "softwareGroups",
        "complyStandards",
        "complyRuleGroups",
        "complyStateCounts",
        "complyCategoryCounts",
        "vulnCriticalHighFindings",
        "vulnSeverityCounts",
    }
    for name, item in items:
        assert item["additionalProperties"] is True, name
        assert item["required"] == list(item["properties"]), name


def test_counts_are_numbers_and_dates_are_text(schema: dict[str, Any]) -> None:
    properties = schema["properties"]
    for name in (
        "installedSoftwareCount",
        "complyFailCount",
        "vulnCriticalCount",
        "patchApplicableCount",
    ):
        assert properties[name]["type"] == ["number", "null"], name
    for name in ("complyLastScan", "vulnLastScan", "vulnOldestCriticalFirstFound"):
        assert properties[name]["type"] == ["string", "null"], name
    assert properties["patchHasAged"]["type"] == ["boolean", "null"]


def test_every_new_module_field_is_nullable(schema: dict[str, Any]) -> None:
    for name in schema["properties"]:
        if name.startswith(("installed", "software", "comply", "vuln", "patch")):
            assert "null" in schema["properties"][name]["type"], name
