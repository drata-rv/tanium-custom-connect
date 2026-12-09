import json
import re
from collections.abc import Callable
from typing import Any

import responses

from fake_drata import TANIUM_URL
from tanium_drata.config import TaniumConfig
from tanium_drata.mapping import Enrichment
from tanium_drata.reducers import reduce_findings, reduce_software

PATCH_VALUES = {
    "100001": (["3"], ["True"], ["Compliant"]),
    "100002": (["0"], ["False"], ["Compliant"]),
    "100003": (["[no results]"], ["[no results]"], ["[no results]"]),
    "100004": (["12"], ["true"], ["Noncompliant"]),
}
PATCH_SENSORS = (
    "Patch - Applicable Patch Count",
    "Patch - Has Aged Applicable Patches",
    "Patch - Patch List Compliance",
)

DEFAULT_PAGES = {
    "endpointInventory": ["tanium_endpoints_page1.json", "tanium_endpoints_page2_last.json"],
    "endpointSoftware": ["tanium_software_page1.json", "tanium_software_page2_last.json"],
    "endpointFindings": ["tanium_findings_page.json"],
}


def with_patch_columns(page: dict[str, Any]) -> dict[str, Any]:
    for edge in page["data"]["endpoints"]["edges"]:
        node = edge["node"]
        values = PATCH_VALUES[str(node["id"])]
        columns = node["sensorReadings"]["columns"]
        columns += [
            {"name": sensor, "values": value, "sensor": {"name": sensor}}
            for sensor, value in zip(PATCH_SENSORS, values, strict=True)
        ]
    return page


def serve_gateway(
    mock: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
    patch: bool = True,
    pages: dict[str, list[str]] | None = None,
) -> list[str]:
    queues = {name: list(files) for name, files in (pages or DEFAULT_PAGES).items()}
    operations: list[str] = []

    def reply(request: Any) -> tuple[int, dict[str, str], str]:
        operation = re.search(r"query (\w+)", json.loads(request.body)["query"]).group(1)  # type: ignore[union-attr]
        operations.append(operation)
        page = load_fixture(queues[operation].pop(0))
        if operation == "endpointInventory" and patch:
            page = with_patch_columns(page)
        return 200, {}, json.dumps(page)

    mock.add_callback("POST", TANIUM_URL, callback=reply, content_type="application/json")
    return operations


def enrichment_from_fixtures(
    load_fixture: Callable[[str], Any], config: TaniumConfig
) -> Enrichment:
    software: dict[str, Any] = {}
    comply: dict[str, Any] = {}
    vulnerabilities: dict[str, Any] = {}
    for name in ("tanium_software_page1.json", "tanium_software_page2_last.json"):
        for edge in load_fixture(name)["data"]["endpoints"]["edges"]:
            found = reduce_software(edge["node"], config.software_groups)
            if found is not None:
                software[str(edge["node"]["id"])] = found
    for edge in load_fixture("tanium_findings_page.json")["data"]["endpoints"]["edges"]:
        node = edge["node"]
        found_findings = reduce_findings(node, config.findings, config.modules, config.rule_groups)
        if found_findings is None:
            continue
        if found_findings.comply is not None:
            comply[str(node["id"])] = found_findings.comply
        if found_findings.vulnerabilities is not None:
            vulnerabilities[str(node["id"])] = found_findings.vulnerabilities
    return Enrichment(config.modules, software, comply, vulnerabilities)
