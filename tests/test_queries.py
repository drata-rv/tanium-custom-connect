import pytest
from graphql import parse

from tanium_drata.config import FINDING_FIELD_DEFAULTS, load_tanium_config
from tanium_drata.queries import (
    base_pass,
    build_query,
    findings_pass,
    findings_query,
    software_pass,
    software_query,
)

ALL_FINDING_MODULES = frozenset({"comply", "vulnerabilities"})


def test_findings_query_selects_each_enabled_module_only() -> None:
    comply = findings_query(frozenset({"comply"}), FINDING_FIELD_DEFAULTS)
    assert "complianceFindings { standard standardVersion profile ruleId state category" in comply
    assert "cveFindings" not in comply
    vulns = findings_query(frozenset({"vulnerabilities"}), FINDING_FIELD_DEFAULTS)
    assert "cveFindings { cveId severity lastScanDate absoluteFirstFoundDate }" in vulns
    assert "complianceFindings" not in vulns


def test_findings_query_uses_overrides_and_omits_nulls() -> None:
    fields = {**FINDING_FIELD_DEFAULTS, "profile": None, "state": "result", "category": "state"}
    query = findings_query(frozenset({"comply"}), fields)
    expected = "complianceFindings { standard standardVersion ruleId result state lastScanDate }"
    assert expected in query


def test_findings_query_does_not_repeat_a_field_name() -> None:
    fields = {**FINDING_FIELD_DEFAULTS, "category": "state"}
    query = findings_query(frozenset({"comply"}), fields)
    assert query.count(" state ") == 1


def test_software_pass_has_its_own_small_default_page_size(env: dict[str, str]) -> None:
    spec = software_pass(load_tanium_config(env))
    assert (spec.name, spec.page_size) == ("software", 50)
    assert spec.query == software_query()


def test_findings_pass_uses_the_comply_page_size_and_names_the_override_variable(
    env: dict[str, str],
) -> None:
    env["TANIUM_MODULES"] = "comply"
    spec = findings_pass(load_tanium_config(env))
    assert (spec.name, spec.page_size) == ("findings", 25)
    assert "TANIUM_FINDING_FIELDS" in spec.field_hint


def test_base_pass_lists_the_configured_sensors_for_error_hints(env: dict[str, str]) -> None:
    env["TANIUM_MODULES"] = "patch"
    spec = base_pass(load_tanium_config(env))
    assert "Patch - Applicable Patch Count" in spec.sensors
    assert "Storage Encryption Status" in spec.sensors
    assert 'name: "Patch - Has Aged Applicable Patches"' in spec.query


@pytest.mark.parametrize(
    "query",
    [
        build_query(["Firewall Status"]),
        software_query(),
        findings_query(ALL_FINDING_MODULES, FINDING_FIELD_DEFAULTS),
        findings_query(frozenset({"comply"}), {**FINDING_FIELD_DEFAULTS, "profile": None}),
    ],
)
def test_every_generated_query_is_valid_graphql_syntax(query: str) -> None:
    parse(query)


def test_endpoint_level_scan_fields_are_selected_beside_the_findings_when_named() -> None:
    fields = {**FINDING_FIELD_DEFAULTS, "endpointComplianceScan": "lastComplyScan"}
    both = findings_query(ALL_FINDING_MODULES, fields)
    assert "lastComplyScan" in both
    assert "cveFindings" in both
    only_vulns = findings_query(frozenset({"vulnerabilities"}), fields)
    assert "lastComplyScan" not in only_vulns


def test_endpoint_level_scan_fields_are_absent_by_default() -> None:
    query = findings_query(ALL_FINDING_MODULES, FINDING_FIELD_DEFAULTS)
    assert "compliance { complianceFindings {" in query
    assert query.count("{") == query.count("}")
