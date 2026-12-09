from typing import Any

import pytest

from tanium_drata.config import FindingConfig, load_tanium_config
from tanium_drata.errors import MappingError
from tanium_drata.groups import parse_groups
from tanium_drata.models import Application, ComplyStandard, GroupMatch
from tanium_drata.reducers import (
    earliest,
    latest,
    parse_count,
    parse_flag,
    parse_timestamp,
    reduce_findings,
    reduce_software,
)

ALL = frozenset({"comply", "vulnerabilities"})


@pytest.fixture
def findings_config(env: dict[str, str]) -> FindingConfig:
    return load_tanium_config(env).findings


def finding(**values: Any) -> dict[str, Any]:
    return {
        "standard": "CIS",
        "standardVersion": "1.0",
        "profile": "L1",
        "ruleId": "r1",
        "state": "pass",
        "category": "Info",
        "lastScanDate": "2026-12-01T00:00:00Z",
        **values,
    }


def cve(**values: Any) -> dict[str, Any]:
    return {
        "cveId": "CVE-1",
        "severity": "High",
        "lastScanDate": "2026-12-02T00:00:00Z",
        "absoluteFirstFoundDate": "2026-11-01T00:00:00Z",
        **values,
    }


def run(
    config: FindingConfig,
    complying: Any = None,
    cves: Any = None,
    modules: frozenset[str] = ALL,
    rule_groups: Any = None,
) -> Any:
    node = {"id": "1", "compliance": {"complianceFindings": complying, "cveFindings": cves}}
    return reduce_findings(node, config, modules, rule_groups)


# ----------------------------------------------------------------------------- software
def software(items: Any, groups: Any = None) -> Any:
    return reduce_software({"id": "1", "installedApplications": items}, groups)


def test_no_application_data_means_no_evidence() -> None:
    assert reduce_software({"id": "1"}, None) is None
    assert software(None) is None


def test_applications_are_sorted_and_counted_with_duplicates_kept() -> None:
    result = software(
        [
            {"name": "Zed", "version": "2"},
            {"name": "Alpha", "version": "1"},
            {"name": "Alpha", "version": None},
            {"name": "Alpha", "version": "1"},
        ]
    )
    assert result.installed_software == [
        Application("Alpha", None),
        Application("Alpha", "1"),
        Application("Alpha", "1"),
        Application("Zed", "2"),
    ]
    assert result.installed_software_count == 4
    assert result.software_groups is None


def test_empty_application_list_is_evidence_not_a_gap() -> None:
    result = software([])
    assert (result.installed_software, result.installed_software_count) == ([], 0)


def test_unavailable_version_markers_become_none() -> None:
    result = software([{"name": "App", "version": "[no results]"}])
    assert result.installed_software == [Application("App", None)]


@pytest.mark.parametrize(
    "items", ["text", {"a": 1}, ["x"], [{"version": "1"}], [{"name": ""}], [{"name": 5}]]
)
def test_malformed_applications_fail_loudly(items: Any) -> None:
    with pytest.raises(MappingError):
        software(items)


def test_malformed_version_fails_loudly() -> None:
    with pytest.raises(MappingError, match="version: expected text"):
        software([{"name": "App", "version": 3}])


def test_software_groups_match_the_displayed_text() -> None:
    groups = parse_groups({"bad": ["^torrent", r"app 1\.0"], "none": ["zzz"]}, "V")
    result = software(
        [
            {"name": "TorrentThing", "version": "9"},
            {"name": "App", "version": "1.0"},
            {"name": "Other"},
        ],
        groups,
    )
    assert result.software_groups == [
        GroupMatch("bad", 2, ["App 1.0", "TorrentThing 9"]),
        GroupMatch("none", 0, []),
    ]


# ----------------------------------------------------------------------------- findings shape
def test_missing_compliance_data_means_no_evidence(findings_config: FindingConfig) -> None:
    assert reduce_findings({"id": "1"}, findings_config, ALL, None) is None
    assert reduce_findings({"id": "1", "compliance": None}, findings_config, ALL, None) is None


def test_non_object_compliance_fails_loudly(findings_config: FindingConfig) -> None:
    with pytest.raises(MappingError, match="compliance: expected an object"):
        reduce_findings({"id": "1", "compliance": []}, findings_config, ALL, None)


def test_null_finding_lists_mean_no_evidence_per_module(findings_config: FindingConfig) -> None:
    result = run(findings_config, complying=None, cves=[])
    assert result.comply is None
    assert result.vulnerabilities is not None


def test_only_enabled_modules_are_reduced(findings_config: FindingConfig) -> None:
    only_comply = run(findings_config, [finding()], [cve()], frozenset({"comply"}))
    assert only_comply.comply is not None
    assert only_comply.vulnerabilities is None
    only_vulns = run(findings_config, [finding()], [cve()], frozenset({"vulnerabilities"}))
    assert only_vulns.comply is None
    assert only_vulns.vulnerabilities is not None


@pytest.mark.parametrize("rows", ["text", {"a": 1}, ["x"], [1]])
def test_malformed_finding_lists_fail_loudly(findings_config: FindingConfig, rows: Any) -> None:
    with pytest.raises(MappingError, match="expected a list of objects"):
        run(findings_config, complying=rows)
    with pytest.raises(MappingError, match="expected a list of objects"):
        run(findings_config, cves=rows)


def test_non_text_cells_fail_loudly(findings_config: FindingConfig) -> None:
    with pytest.raises(MappingError, match="state: expected text"):
        run(findings_config, complying=[finding(state=1)])


# ----------------------------------------------------------------------------- comply
def test_comply_counts_failures_and_errors_case_insensitively(
    findings_config: FindingConfig,
) -> None:
    rows = [
        finding(ruleId="a", state="FAIL"),
        finding(ruleId="b", state="fail", category="error"),
        finding(ruleId="b", state="Fail"),
        finding(ruleId="c", state="pass", category="Error"),
        finding(ruleId="d", state=None, category=None),
    ]
    result = run(findings_config, complying=rows).comply
    assert result.comply_fail_count == 3
    assert result.comply_error_count == 2
    assert result.comply_failed_rule_ids == ["a", "b"]


def test_comply_standards_are_distinct_sorted_and_skip_empty(
    findings_config: FindingConfig,
) -> None:
    rows = [
        finding(standard="CIS", standardVersion="2.0", profile="L2"),
        finding(standard="CIS", standardVersion="1.0", profile="L1"),
        finding(standard="CIS", standardVersion="1.0", profile="L1"),
        finding(standard=None, standardVersion=None, profile=None),
        finding(standard="STIG", standardVersion=None, profile=None),
    ]
    result = run(findings_config, complying=rows).comply
    assert result.comply_standards == [
        ComplyStandard("CIS", "1.0", "L1"),
        ComplyStandard("CIS", "2.0", "L2"),
        ComplyStandard("STIG", None, None),
    ]


def test_comply_last_scan_is_the_newest_date_in_its_original_text(
    findings_config: FindingConfig,
) -> None:
    rows = [
        finding(lastScanDate="2026-12-01T00:00:00Z"),
        finding(lastScanDate="2026-12-05T10:00:00+00:00"),
        finding(lastScanDate=None),
        finding(lastScanDate="2026-12-03"),
    ]
    assert (
        run(findings_config, complying=rows).comply.comply_last_scan == "2026-12-05T10:00:00+00:00"
    )


def test_empty_comply_findings_are_evidence_with_zero_counts(
    findings_config: FindingConfig,
) -> None:
    result = run(findings_config, complying=[]).comply
    assert result.comply_fail_count == 0
    assert result.comply_error_count == 0
    assert result.comply_failed_rule_ids == []
    assert result.comply_standards == []
    assert result.comply_last_scan is None


def test_rule_groups_match_failed_rule_ids_only(findings_config: FindingConfig) -> None:
    groups = parse_groups({"accounts": ["guest", "default"], "logging": ["audit"]}, "V")
    rows = [
        finding(ruleId="xccdf_guest_disabled", state="fail"),
        finding(ruleId="xccdf_default_account", state="fail"),
        finding(ruleId="xccdf_audit_policy", state="pass"),
    ]
    result = run(findings_config, complying=rows, rule_groups=groups).comply
    assert result.comply_rule_groups == [
        GroupMatch("accounts", 2, ["xccdf_default_account", "xccdf_guest_disabled"]),
        GroupMatch("logging", 0, []),
    ]


def test_configured_vocabulary_and_field_names_are_used(env: dict[str, str]) -> None:
    env["TANIUM_COMPLY_FAIL_STATE"] = "Failed"
    env["TANIUM_COMPLY_ERROR_CATEGORY"] = "ScanError"
    env["TANIUM_FINDING_FIELDS"] = '{"state": "result", "complianceScanDate": "scannedAt"}'
    config = load_tanium_config(env).findings
    rows = [
        {"result": "Failed", "ruleId": "r", "category": "ScanError", "scannedAt": "2026-01-01"},
        {"result": "ok", "ruleId": "s", "category": "x", "scannedAt": "2026-02-01"},
    ]
    result = run(config, complying=rows).comply
    assert (result.comply_fail_count, result.comply_error_count) == (1, 1)
    assert result.comply_last_scan == "2026-02-01"


# ----------------------------------------------------------------------------- vulnerabilities
def test_vulnerabilities_are_bucketed_by_severity_case_insensitively(
    findings_config: FindingConfig,
) -> None:
    rows = [
        cve(severity="CRITICAL"),
        cve(severity="critical"),
        cve(severity="High"),
        cve(severity="Medium"),
        cve(severity="low"),
        cve(severity="Informational"),
        cve(severity=None),
    ]
    result = run(findings_config, cves=rows).vulnerabilities
    assert (result.vuln_critical_count, result.vuln_high_count) == (2, 1)
    assert (result.vuln_medium_count, result.vuln_low_count, result.vuln_other_count) == (1, 1, 2)


def test_oldest_first_found_is_per_severity_and_keeps_original_text(
    findings_config: FindingConfig,
) -> None:
    rows = [
        cve(severity="Critical", absoluteFirstFoundDate="2026-11-20T00:00:00Z"),
        cve(severity="Critical", absoluteFirstFoundDate="2026-11-10"),
        cve(severity="High", absoluteFirstFoundDate="2026-10-01T00:00:00Z"),
        cve(severity="Low", absoluteFirstFoundDate=None),
    ]
    result = run(findings_config, cves=rows).vulnerabilities
    assert result.vuln_oldest_critical_first_found == "2026-11-10"
    assert result.vuln_oldest_high_first_found == "2026-10-01T00:00:00Z"
    assert result.vuln_oldest_medium_first_found is None
    assert result.vuln_oldest_low_first_found is None


def test_cve_id_lists_cover_critical_and_high_only_sorted_unique(
    findings_config: FindingConfig,
) -> None:
    rows = [
        cve(cveId="CVE-3", severity="Critical"),
        cve(cveId="CVE-1", severity="Critical"),
        cve(cveId="CVE-1", severity="Critical"),
        cve(cveId="CVE-2", severity="High"),
        cve(cveId="CVE-9", severity="Medium"),
    ]
    result = run(findings_config, cves=rows).vulnerabilities
    assert result.vuln_critical_cve_ids == ["CVE-1", "CVE-3"]
    assert result.vuln_high_cve_ids == ["CVE-2"]


def test_vulnerability_last_scan_and_empty_list(findings_config: FindingConfig) -> None:
    rows = [cve(lastScanDate="2026-12-01"), cve(lastScanDate="2026-12-09T00:00:00Z")]
    assert run(findings_config, cves=rows).vulnerabilities.vuln_last_scan == "2026-12-09T00:00:00Z"
    empty = run(findings_config, cves=[]).vulnerabilities
    assert empty.vuln_critical_count == 0
    assert empty.vuln_last_scan is None
    assert empty.vuln_critical_cve_ids == []


def test_the_first_found_field_name_is_configurable(env: dict[str, str]) -> None:
    env["TANIUM_FINDING_FIELDS"] = '{"cveFirstFound": "firstFound"}'
    config = load_tanium_config(env).findings
    rows = [{"cveId": "C", "severity": "High", "firstFound": "2026-01-01"}]
    assert run(config, cves=rows).vulnerabilities.vuln_oldest_high_first_found == "2026-01-01"


# ----------------------------------------------------------------------------- dates and parsing
@pytest.mark.parametrize(
    "text",
    ["2026-12-08T15:41:07Z", "2026-12-08T15:41:07+00:00", "2026-12-08 15:41:07", "2026-12-08"],
)
def test_common_iso_dates_parse_as_aware_values(text: str) -> None:
    assert parse_timestamp(text, "x").tzinfo is not None


@pytest.mark.parametrize("text", ["", "yesterday", "12/08/2026", "2026-13-45"])
def test_unrecognized_dates_fail_loudly(text: str) -> None:
    with pytest.raises(MappingError, match="unrecognized date"):
        parse_timestamp(text, "x")


def test_latest_and_earliest_compare_across_zones_and_return_original_text() -> None:
    values = ["2026-12-08T23:00:00-08:00", "2026-12-09T08:00:00Z", "2026-12-09"]
    assert latest(values, "x") == "2026-12-09T08:00:00Z"
    assert earliest(values, "x") == "2026-12-09"


def test_latest_of_nothing_is_none() -> None:
    assert latest([], "x") is None
    assert earliest([], "x") is None


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        (["3"], 3),
        ([" 12 "], 12),
        (["0"], 0),
        (["-1"], None),
        (["3.5"], None),
        (["a"], None),
        (["1", "2"], None),
        ([], None),
        (None, None),
    ],
)
def test_parse_count_is_strict(values: Any, expected: Any) -> None:
    assert parse_count(values) == expected


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        (["True"], True),
        (["false"], False),
        ([" TRUE "], True),
        (["yes"], None),
        (["1"], None),
        (["true", "false"], None),
        ([], None),
        (None, None),
    ],
)
def test_parse_flag_is_strict(values: Any, expected: Any) -> None:
    assert parse_flag(values) is expected


def test_omitted_optional_fields_make_dependent_outputs_null_not_zero(
    env: dict[str, str],
) -> None:
    env["TANIUM_FINDING_FIELDS"] = (
        '{"category": null, "profile": null, "cveId": null, "complianceScanDate": null}'
    )
    config = load_tanium_config(env).findings
    comply = run(config, complying=[{"standard": "CIS", "state": "fail", "ruleId": "r"}]).comply
    assert comply.comply_error_count is None
    assert comply.comply_last_scan is None
    assert comply.comply_fail_count == 1
    assert comply.comply_standards == [ComplyStandard("CIS", None, None)]
    vulns = run(config, cves=[{"severity": "Critical"}]).vulnerabilities
    assert vulns.vuln_critical_cve_ids is None
    assert vulns.vuln_high_cve_ids is None
    assert vulns.vuln_critical_count == 1
