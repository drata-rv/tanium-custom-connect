import json
import logging
from collections.abc import Callable
from typing import Any

import pytest
import requests
import responses

from tanium_drata.config import OPTIONAL_FIELD_GROUPS, TaniumConfig, load_tanium_config
from tanium_drata.errors import TaniumError, TransportError
from tanium_drata.tanium import GATEWAY_PATH, OPTIONAL_FIELDS, TaniumClient, build_query

URL = "https://example-api.cloud.tanium.com" + GATEWAY_PATH


@pytest.fixture
def config(env: dict[str, str]) -> TaniumConfig:
    env["TANIUM_PAGE_SIZE"] = "2"
    return load_tanium_config(env)


def sent_bodies() -> list[dict[str, Any]]:
    return [json.loads(call.request.body) for call in responses.calls]


@responses.activate
def test_token_is_sent_in_session_header(
    config: TaniumConfig, load_fixture: Callable[[str], Any]
) -> None:
    responses.post(URL, json=load_fixture("tanium_endpoints_page2_last.json"))
    TaniumClient(config).fetch_endpoint_nodes()
    request = responses.calls[0].request
    assert request.headers["session"] == "token-test-0001"
    assert "Authorization" not in request.headers


@responses.activate
def test_pagination_follows_cursors_until_last_page(
    config: TaniumConfig, load_fixture: Callable[[str], Any]
) -> None:
    responses.post(URL, json=load_fixture("tanium_endpoints_page1.json"))
    responses.post(URL, json=load_fixture("tanium_endpoints_page2_last.json"))
    nodes = TaniumClient(config).fetch_endpoint_nodes()
    assert [str(node["id"]) for node in nodes] == ["100001", "100002", "100003", "100004"]
    first, second = sent_bodies()
    assert first["variables"] == {"first": 2, "after": None}
    assert second["variables"] == {"first": 2, "after": "cursor-page-2"}
    assert first["query"] == second["query"]


@responses.activate
def test_duplicate_ids_across_pages_are_dropped(
    config: TaniumConfig, load_fixture: Callable[[str], Any]
) -> None:
    page1 = load_fixture("tanium_endpoints_page1.json")
    page2 = load_fixture("tanium_endpoints_page2_last.json")
    page2["data"]["endpoints"]["edges"].append(page1["data"]["endpoints"]["edges"][0])
    responses.post(URL, json=page1)
    responses.post(URL, json=page2)
    assert len(TaniumClient(config).fetch_endpoint_nodes()) == 4


@responses.activate
def test_hasnextpage_without_cursor_fails(
    config: TaniumConfig, load_fixture: Callable[[str], Any]
) -> None:
    page = load_fixture("tanium_endpoints_page1.json")
    page["data"]["endpoints"]["pageInfo"]["endCursor"] = None
    responses.post(URL, json=page)
    with pytest.raises(TaniumError, match="did not advance"):
        TaniumClient(config).fetch_endpoint_nodes()


@responses.activate
def test_repeated_cursor_fails_instead_of_looping(
    config: TaniumConfig, load_fixture: Callable[[str], Any]
) -> None:
    page = json.dumps(load_fixture("tanium_endpoints_page1.json"))
    calls = []

    def serve(request: Any) -> tuple[int, dict[str, str], str]:
        calls.append(request)
        if len(calls) > 4:
            raise RuntimeError("pagination kept requesting the same cursor")
        return 200, {}, page

    responses.add_callback(responses.POST, URL, callback=serve, content_type="application/json")
    with pytest.raises(TaniumError, match="did not advance"):
        TaniumClient(config).fetch_endpoint_nodes()
    assert len(calls) == 2


@responses.activate
def test_partial_errors_keep_data_and_are_logged(
    config: TaniumConfig, load_fixture: Callable[[str], Any], caplog: pytest.LogCaptureFixture
) -> None:
    responses.post(URL, json=load_fixture("tanium_endpoints_partial_error.json"))
    with caplog.at_level(logging.WARNING):
        nodes = TaniumClient(config).fetch_endpoint_nodes()
    assert len(nodes) == 1
    assert "must refer to an existing sensor" in caplog.text


@responses.activate
def test_resource_exhausted_is_not_retried_and_hints_page_size(
    config: TaniumConfig, load_fixture: Callable[[str], Any]
) -> None:
    responses.post(URL, json=load_fixture("tanium_error_resource_exhausted.json"))
    with pytest.raises(TaniumError, match="lower TANIUM_PAGE_SIZE"):
        TaniumClient(config).fetch_endpoint_nodes()
    assert len(responses.calls) == 1


@responses.activate
def test_invalid_argument_error_fails_loudly(
    config: TaniumConfig, load_fixture: Callable[[str], Any]
) -> None:
    responses.post(URL, json=load_fixture("tanium_error_invalid_argument.json"))
    with pytest.raises(TaniumError, match="Invalid request"):
        TaniumClient(config).fetch_endpoint_nodes()


@responses.activate
def test_503_waits_sixty_seconds_then_retries_same_cursor(
    config: TaniumConfig, load_fixture: Callable[[str], Any], waits: list[float]
) -> None:
    responses.post(URL, status=503, body="busy")
    responses.post(URL, json=load_fixture("tanium_endpoints_page2_last.json"))
    assert len(TaniumClient(config).fetch_endpoint_nodes()) == 1
    assert waits == [60.0]
    assert sent_bodies()[0] == sent_bodies()[1]


@responses.activate
def test_persistent_503_ends_in_an_error(config: TaniumConfig) -> None:
    for _ in range(3):
        responses.post(URL, status=503, body="busy")
    with pytest.raises(TaniumError, match="HTTP 503"):
        TaniumClient(config).fetch_endpoint_nodes()
    assert len(responses.calls) == 3


@responses.activate
def test_rejected_token_is_not_retried(config: TaniumConfig) -> None:
    responses.post(URL, status=401, body="denied")
    with pytest.raises(TaniumError, match="rejected the API token"):
        TaniumClient(config).fetch_endpoint_nodes()
    assert len(responses.calls) == 1


@responses.activate
def test_network_failure_surfaces_as_transport_error(config: TaniumConfig) -> None:
    for _ in range(3):
        responses.post(URL, body=requests.ConnectionError("refused"))
    with pytest.raises(TransportError):
        TaniumClient(config).fetch_endpoint_nodes()


@responses.activate
def test_non_json_body_fails(config: TaniumConfig) -> None:
    responses.post(URL, body="<html>proxy</html>")
    with pytest.raises(TaniumError, match="not JSON"):
        TaniumClient(config).fetch_endpoint_nodes()


@responses.activate
def test_token_never_appears_in_error_text(config: TaniumConfig) -> None:
    responses.post(URL, status=400, body="bad query")
    with pytest.raises(TaniumError) as caught:
        TaniumClient(config).fetch_endpoint_nodes()
    assert "token-test-0001" not in str(caught.value)


def test_query_lists_only_configured_sensors(env: dict[str, str]) -> None:
    env["TANIUM_SENSOR_AUTO_UPDATE"] = 'Policy "Quoted"'
    query = build_query(load_tanium_config(env).sensors.configured())
    assert '{name: "Storage Encryption Status"}' in query
    assert '{name: "Policy \\"Quoted\\""}' in query
    assert "Registry Value Data" not in query


def test_query_without_sensors_omits_sensor_readings() -> None:
    assert "sensorReadings" not in build_query([])


@responses.activate
@pytest.mark.parametrize(
    "page",
    [
        {"data": {"endpoints": {"edges": "none", "pageInfo": {"hasNextPage": False}}}},
        {"data": {"endpoints": {"edges": [], "pageInfo": {}}}},
        {"data": {"endpoints": {"edges": [{"cursor": "c"}], "pageInfo": {"hasNextPage": False}}}},
        {"data": "unexpected"},
    ],
)
def test_malformed_pages_fail_with_a_tanium_error(
    config: TaniumConfig, page: dict[str, Any]
) -> None:
    responses.post(URL, json=page)
    with pytest.raises(TaniumError):
        TaniumClient(config).fetch_endpoint_nodes()


def test_optional_field_groups_match_the_config_names() -> None:
    assert set(OPTIONAL_FIELDS) == OPTIONAL_FIELD_GROUPS


def test_query_includes_optional_groups_by_default() -> None:
    query = build_query([])
    assert "isEncrypted" in query
    assert "primaryUser { name email }" in query
    assert "windowsDefender" in query


def test_skipped_groups_are_left_out_of_the_query() -> None:
    query = build_query([], frozenset({"sentinel", "isEncrypted"}))
    assert "windowsDefender" not in query
    assert "isEncrypted" not in query
    assert "primaryUser { name email }" in query


@responses.activate
def test_skip_fields_reach_the_request(
    env: dict[str, str], load_fixture: Callable[[str], Any]
) -> None:
    env["TANIUM_SKIP_FIELDS"] = "sentinel"
    responses.post(URL, json=load_fixture("tanium_endpoints_page2_last.json"))
    TaniumClient(load_tanium_config(env)).fetch_endpoint_nodes()
    assert "windowsDefender" not in sent_bodies()[0]["query"]


@responses.activate
def test_node_without_id_fails_with_a_tanium_error(config: TaniumConfig) -> None:
    page = {
        "data": {
            "endpoints": {"edges": [{"node": {"name": "x"}}], "pageInfo": {"hasNextPage": False}}
        }
    }
    responses.post(URL, json=page)
    with pytest.raises(TaniumError, match="without a node id"):
        TaniumClient(config).fetch_endpoint_nodes()


@responses.activate
def test_dropped_duplicates_are_logged(
    config: TaniumConfig, load_fixture: Callable[[str], Any], caplog: pytest.LogCaptureFixture
) -> None:
    page1 = load_fixture("tanium_endpoints_page1.json")
    page2 = load_fixture("tanium_endpoints_page2_last.json")
    page2["data"]["endpoints"]["edges"].append(page1["data"]["endpoints"]["edges"][0])
    responses.post(URL, json=page1)
    responses.post(URL, json=page2)
    with caplog.at_level(logging.WARNING):
        TaniumClient(config).fetch_endpoint_nodes()
    assert "dropped 1 duplicate endpoint rows" in caplog.text


@responses.activate
def test_persistent_http_500_suggests_a_lower_page_size(config: TaniumConfig) -> None:
    for _ in range(3):
        responses.post(URL, status=500, body="boom")
    with pytest.raises(TaniumError, match="lower TANIUM_PAGE_SIZE"):
        TaniumClient(config).fetch_endpoint_nodes()


@responses.activate
def test_forbidden_names_the_role_and_trusted_ip_requirements(config: TaniumConfig) -> None:
    responses.post(URL, status=403, body="denied")
    with pytest.raises(TaniumError, match=r"Gateway User role.*trusted IP"):
        TaniumClient(config).fetch_endpoint_nodes()
    assert len(responses.calls) == 1


@responses.activate
def test_html_body_points_at_the_api_host(config: TaniumConfig) -> None:
    responses.post(URL, body="<html>console</html>")
    with pytest.raises(TaniumError, match=r"check TANIUM_URL.*-api\.cloud\.tanium\.com"):
        TaniumClient(config).fetch_endpoint_nodes()


@responses.activate
def test_invalid_argument_error_names_the_rejected_sensor(
    config: TaniumConfig, load_fixture: Callable[[str], Any]
) -> None:
    responses.post(URL, json=load_fixture("tanium_error_invalid_argument.json"))
    with pytest.raises(TaniumError, match=r"sensor\(s\) \['Storage Encryption Status'\] rejected"):
        TaniumClient(config).fetch_endpoint_nodes()


@responses.activate
def test_unknown_field_error_points_at_skip_fields(config: TaniumConfig) -> None:
    body = {"errors": [{"message": 'Cannot query field "isEncrypted" on type "Endpoint".'}]}
    responses.post(URL, json=body)
    with pytest.raises(TaniumError, match="TANIUM_SKIP_FIELDS"):
        TaniumClient(config).fetch_endpoint_nodes()


@responses.activate
@pytest.mark.parametrize("cursor", [{"a": 1}, ["x"], 5, ""])
def test_a_non_text_cursor_fails_with_a_tanium_error(config: TaniumConfig, cursor: Any) -> None:
    page = {
        "data": {
            "endpoints": {
                "edges": [{"node": {"id": "1"}}],
                "pageInfo": {"hasNextPage": True, "endCursor": cursor},
            }
        }
    }
    responses.post(URL, json=page)
    with pytest.raises(TaniumError, match="did not advance"):
        TaniumClient(config).fetch_endpoint_nodes()
