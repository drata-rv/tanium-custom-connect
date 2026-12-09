import json
import os
import re
from collections.abc import Callable
from typing import Any

import pytest
import responses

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
        self.filter_works = True
        self.queries: list[dict[str, Any]] = []

    def __call__(self, request: Any) -> tuple[int, dict[str, str], str]:
        body = json.loads(request.body)
        self.queries.append(body)
        text = body["query"]
        if "__type" in text:
            return self._introspect(body["variables"]["name"])
        operation = re.search(r"query (\w+)", text).group(1)  # type: ignore[union-attr]
        if operation in self.failing:
            return 200, {}, json.dumps({"errors": [{"message": "boom"}]})
        if operation == "endpointFindings" and "filter:" in text:
            return self._filtered()
        return 200, {}, json.dumps(self._page(operation))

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

    def _filtered(self) -> tuple[int, dict[str, str], str]:
        if not self.filter_works:
            return 200, {}, json.dumps({"errors": [{"message": "Unknown argument filter"}]})
        page = self.load("tanium_findings_page.json")
        for edge in page["data"]["endpoints"]["edges"]:
            container = edge["node"]["compliance"]
            if container:
                rows = container["complianceFindings"]
                container["complianceFindings"] = [r for r in rows if r["state"] == "fail"]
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
    assert findings["complianceFindings"]["values"]["state"] == ["fail", "pass"]
    categories = findings["complianceFindings"]["values"]["category"]
    assert categories == ["Account", "Error", "Logging", "Session"]
    assert findings["complianceFindings"]["values"]["standardVersion"] == ["2.0.0", "3.0.0"]
    assert findings["cveFindings"]["values"]["severity"] == ["Critical", "High", "Medium"]
    assert findings["complianceFindings"]["sampleDates"][0].startswith("2026-12-0")
    assert findings["cveFindings"]["sampleFirstFoundDates"][0].startswith("2026-")
    assert findings["complianceFindings"]["distinctRuleIds"] == 5
    assert findings["complianceFindings"]["perEndpoint"]["max"] == 4
    assert findings["bytesPerEndpoint"]["max"] > 0
    software = report["passes"]["software"]
    assert software["applicationFields"] == ["name", "version"]
    assert software["applicationsPerEndpoint"] == {"min": 2, "median": 2.5, "max": 3}
    patch = report["passes"]["base"]["patchSensors"]["Patch - Applicable Patch Count"]
    assert patch["columnNames"] == ["Patch - Applicable Patch Count"]
    assert patch["sampleValues"] == ["0", "3", "[no results]"]


def test_probe_lists_introspected_field_names_per_type(
    gateway: Gateway, env: dict[str, str]
) -> None:
    introspection = probe(env)["introspection"]
    assert introspection["Endpoint"] == ["compliance", "installedApplications", "name"]
    assert introspection["EndpointCompliance"] == ["complianceFindings", "cveFindings"]
    assert introspection["ComplianceFinding"] == ["state"]
    assert introspection["CveFinding"] == ["severity"]
    assert introspection["Application"] == ["name"]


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
