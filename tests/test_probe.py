import json
import os
import re
from collections.abc import Callable
from typing import Any

import pytest
import requests
import responses
from graphql import parse

from fake_drata import TANIUM_URL
from gateway import with_patch_columns
from tanium_drata.cli import EXIT_OK, EXIT_USAGE, main
from tanium_drata.config import MODULES, load_tanium_config
from tanium_drata.probe import run_probe
from tanium_drata.tanium import TaniumClient


def listed(type_name: str) -> dict[str, Any]:
    wrapped = {
        "name": None,
        "kind": "NON_NULL",
        "ofType": {
            "name": None,
            "kind": "LIST",
            "ofType": {"name": type_name, "kind": "OBJECT", "ofType": None},
        },
    }
    return wrapped


TYPES = {
    "Endpoint": {
        "name": {"name": "String", "kind": "SCALAR", "ofType": None},
        "compliance": {"name": "EndpointCompliance", "kind": "OBJECT", "ofType": None},
        "installedApplications": listed("Application"),
    },
    "EndpointCompliance": {
        "complianceFindings": listed("ComplianceFinding"),
        "cveFindings": listed("CveFinding"),
    },
    "Application": {"name": {"name": "String", "kind": "SCALAR", "ofType": None}},
    "ComplianceFinding": {"state": {"name": "String", "kind": "SCALAR", "ofType": None}},
    "CveFinding": {"severity": {"name": "String", "kind": "SCALAR", "ofType": None}},
}


class Gateway:
    def __init__(self, load_fixture: Callable[[str], Any]) -> None:
        self.load = load_fixture
        self.introspection = True
        self.failing: set[str] = set()
        self.failing_sensors: set[str] = set()
        self.drop_connection: set[str] = set()
        self.filter_works = True
        self.queries: list[dict[str, Any]] = []

    def __call__(self, request: Any) -> tuple[int, dict[str, str], str]:
        body = json.loads(request.body)
        self.queries.append(body)
        text = body["query"]
        if "__type" in text:
            return self._introspect(body["variables"]["name"])
        operation = re.search(r"query (\w+)", text).group(1)  # type: ignore[union-attr]
        if operation in self.drop_connection:
            raise requests.ConnectionError("reset by peer")
        if operation in self.failing:
            return 200, {}, json.dumps({"errors": [{"message": "boom"}]})
        if operation == "endpointSensor":
            return self._sensor_page(text)
        if operation == "endpointFindings" and "filter:" in text:
            return self._filtered(text)
        return 200, {}, json.dumps(self._page(operation))

    def _sensor_page(self, text: str) -> tuple[int, dict[str, str], str]:
        sensor = re.search(r'name: "([^"]+)"', text).group(1)  # type: ignore[union-attr]
        if sensor in self.failing_sensors:
            return (
                200,
                {},
                json.dumps({"errors": [{"message": "must refer to an existing sensor"}]}),
            )
        page = with_patch_columns(self.load("tanium_endpoints_page1.json"))
        for edge in page["data"]["endpoints"]["edges"]:
            node = edge["node"]
            node["sensorReadings"]["columns"] = [
                c for c in node["sensorReadings"]["columns"] if c["sensor"]["name"] == sensor
            ]
        return 200, {}, json.dumps(page)

    def _introspect(self, name: str) -> tuple[int, dict[str, str], str]:
        if not self.introspection:
            return 200, {}, json.dumps({"errors": [{"message": "introspection is disabled"}]})
        fields = [{"name": k, "type": v} for k, v in TYPES.get(name, {}).items()]
        described = {"fields": fields} if name in TYPES else None
        return 200, {}, json.dumps({"data": {"__type": described}})

    def _page(self, operation: str) -> dict[str, Any]:
        if operation == "endpointInventory":
            return with_patch_columns(self.load("tanium_endpoints_page1.json"))
        if operation == "endpointSoftware":
            return self.load("tanium_software_page1.json")
        return self.load("tanium_findings_page.json")

    def _filtered(self, text: str) -> tuple[int, dict[str, str], str]:
        if not self.filter_works:
            return 200, {}, json.dumps({"errors": [{"message": "Unknown argument filter"}]})
        wanted = json.loads(re.search(r'value: ("(?:[^"\\]|\\.)*")', text).group(1))  # type: ignore[union-attr]
        page = self.load("tanium_findings_page.json")
        for edge in page["data"]["endpoints"]["edges"]:
            container = edge["node"]["compliance"]
            if container:
                rows = container["complianceFindings"]
                container["complianceFindings"] = [r for r in rows if r["state"] == wanted]
        return 200, {}, json.dumps(page)


@pytest.fixture
def gateway(mock_http: responses.RequestsMock, load_fixture: Callable[[str], Any]) -> Gateway:
    fake = Gateway(load_fixture)
    mock_http.add_callback("POST", TANIUM_URL, callback=fake, content_type="application/json")
    return fake


def probe(env: dict[str, str], sample: int = 25) -> dict[str, Any]:
    env["TANIUM_MODULES"] = ",".join(sorted(MODULES))
    config = load_tanium_config(env)
    return run_probe(TaniumClient(config), config, sample)


def test_probe_reports_real_vocabularies_sizes_and_sensor_output(
    gateway: Gateway, env: dict[str, str]
) -> None:
    report = probe(env)
    findings = report["passes"]["findings"]
    comply = findings["complianceFindings"]
    assert comply["values"]["state"] == ["fail", "pass"]
    assert comply["values"]["category"] == ["Account", "Error", "Logging", "Session"]
    assert comply["values"]["standardVersion"] == ["2.0.0", "3.0.0"]
    assert comply["distinctRuleIds"] == 5
    assert comply["perEndpoint"]["max"] == 4
    assert comply["fieldTypes"]["state"] == ["str"]
    assert comply["scanDates"] == {
        "count": 5,
        "oldest": "2026-12-05T02:00:00Z",
        "newest": "2026-12-08T02:00:00Z",
        "unparsed": [],
    }
    cves = findings["cveFindings"]
    assert cves["values"]["severity"] == ["Critical", "High", "Medium"]
    assert cves["firstFoundDates"]["oldest"] == "2026-10-01T00:00:00Z"
    assert cves["firstFoundDates"]["newest"] == "2026-12-01T00:00:00Z"
    assert findings["bytesPerEndpoint"]["max"] > 0
    software = report["passes"]["software"]
    assert software["fieldTypes"] == {"name": ["str"], "version": ["str"]}
    assert software["applicationsPerEndpoint"] == {"min": 2, "median": 2.5, "max": 3}
    sensors = report["passes"]["base"]["sensors"]
    patch = sensors["Patch - Applicable Patch Count"]
    assert patch["columnNames"] == ["Patch - Applicable Patch Count"]
    assert patch["sampleValues"] == ["0", "3", "[no results]"]
    assert sensors["Storage Encryption Status"]["sampleValues"] == [
        "C: Encrypted",
        "FileVault On",
        "[no results]",
    ]


def test_probe_lists_introspected_field_names_with_their_types(
    gateway: Gateway, env: dict[str, str]
) -> None:
    introspection = probe(env)["introspection"]
    assert introspection["Endpoint"] == {
        "compliance": "EndpointCompliance",
        "installedApplications": "Application",
        "name": "String",
    }
    assert introspection["EndpointCompliance"] == {
        "complianceFindings": "ComplianceFinding",
        "cveFindings": "CveFinding",
    }
    assert introspection["ComplianceFinding"] == {"state": "String"}
    assert introspection["CveFinding"] == {"severity": "String"}
    assert introspection["Application"] == {"name": "String"}


def test_probe_continues_when_introspection_is_disabled(
    gateway: Gateway, env: dict[str, str]
) -> None:
    gateway.introspection = False
    report = probe(env)
    assert "introspection is disabled" in report["introspection"]["unavailable"]
    assert report["passes"]["findings"]["endpoints"] == 5


def test_a_failing_pass_is_reported_without_stopping_the_others(
    gateway: Gateway, env: dict[str, str]
) -> None:
    gateway.failing = {"endpointFindings"}
    passes = probe(env)["passes"]
    assert "boom" in passes["findings"]["error"]
    assert passes["software"]["endpoints"] == 2
    assert passes["base"]["endpoints"] == 3


def test_every_pass_is_sampled_with_the_requested_size(
    gateway: Gateway, env: dict[str, str]
) -> None:
    probe(env, sample=7)
    sizes = {q["variables"]["first"] for q in gateway.queries if "__type" not in q["query"]}
    assert sizes == {7}


def test_the_report_contains_no_endpoint_identity(gateway: Gateway, env: dict[str, str]) -> None:
    text = json.dumps(probe(env))
    for secret in ("win-lt-0142", "example.com", "jane.doe", "TEST-SERIAL", "192.0.2."):
        assert secret not in text


def test_filter_support_is_checked_against_the_fail_state(
    gateway: Gateway, env: dict[str, str]
) -> None:
    check = probe(env)["passes"]["findings"]["filterOnState"]
    assert check == {"works": True, "everyRowMatches": True, "rows": 2}


def test_a_tenant_without_filters_is_reported(gateway: Gateway, env: dict[str, str]) -> None:
    gateway.filter_works = False
    check = probe(env)["passes"]["findings"]["filterOnState"]
    assert check["works"] is False
    assert "Unknown argument filter" in check["error"]


def test_the_probe_command_prints_json_and_forces_every_module(
    gateway: Gateway,
    env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    tanium_only = {key: value for key, value in env.items() if key.startswith("TANIUM_")}
    monkeypatch.setattr(os, "environ", tanium_only)
    assert main(["probe", "--sample", "5"]) == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["sample"] == 5
    assert report["passes"]["findings"]["endpoints"] == 5


@pytest.mark.parametrize(
    "argv",
    [
        ["probe", "--dry-run"],
        ["probe", "--accept-shrink"],
        ["probe", "--sample", "0"],
        ["probe", "--sample", "201"],
    ],
)
def test_probe_option_errors_are_usage_errors(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        main(argv)
    assert caught.value.code == EXIT_USAGE


def test_probe_needs_tanium_configuration(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(os, "environ", {})
    assert main(["probe"]) == EXIT_USAGE


def test_a_transport_failure_in_one_pass_does_not_abort_the_probe(
    gateway: Gateway, env: dict[str, str]
) -> None:
    gateway.drop_connection = {"endpointFindings"}
    passes = probe(env)["passes"]
    assert "ConnectionError" in passes["findings"]["error"]
    assert passes["software"]["endpoints"] == 2


def test_one_unregistered_sensor_does_not_hide_the_others(
    gateway: Gateway, env: dict[str, str]
) -> None:
    gateway.failing_sensors = {"Patch - Has Aged Applicable Patches"}
    sensors = probe(env)["passes"]["base"]["sensors"]
    assert "existing sensor" in sensors["Patch - Has Aged Applicable Patches"]["error"]
    assert sensors["Patch - Applicable Patch Count"]["sampleValues"] == ["0", "3", "[no results]"]


def test_filter_check_on_zero_rows_does_not_claim_every_row_matches(
    gateway: Gateway, env: dict[str, str]
) -> None:
    env["TANIUM_COMPLY_FAIL_STATE"] = "nothing-matches"
    check = probe(env)["passes"]["findings"]["filterOnState"]
    assert check["rows"] == 0
    assert check["everyRowMatches"] is None


def test_the_fail_state_is_sent_as_an_escaped_graphql_string(
    gateway: Gateway, env: dict[str, str]
) -> None:
    env["TANIUM_COMPLY_FAIL_STATE"] = 'fa"il'
    probe(env)
    filtered = [q["query"] for q in gateway.queries if "filter:" in q["query"]]
    assert filtered
    assert 'value: "fa\\"il"' in filtered[0]
    parse(filtered[0])


def test_unparseable_dates_are_listed_instead_of_dropped(
    gateway: Gateway, env: dict[str, str], load_fixture: Callable[[str], Any]
) -> None:
    original = gateway.load

    def odd_dates(name: str) -> Any:
        page = original(name)
        if name == "tanium_findings_page.json":
            first = page["data"]["endpoints"]["edges"][0]["node"]["compliance"]
            first["complianceFindings"][0]["lastScanDate"] = "12/07/2026"
        return page

    gateway.load = odd_dates
    dates = probe(env)["passes"]["findings"]["complianceFindings"]["scanDates"]
    assert dates["unparsed"] == ["12/07/2026"]
    assert dates["count"] == 5
