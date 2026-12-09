import json
import logging
import re
from datetime import UTC, datetime
from typing import Any

import pytest
import responses

from fake_drata import BASE, RESOURCE
from tanium_drata.config import load_drata_config
from tanium_drata.drata import DrataClient, new_session_id, resource_schema
from tanium_drata.errors import DrataError, TransportError

RECORD = {"id": "100001", "name": "win-lt-0142.example.com"}
SESSION = RESOURCE + "/sessions/sync-20261208T020000"


@pytest.fixture
def client(env: dict[str, str]) -> DrataClient:
    return DrataClient(load_drata_config(env))


def stored(record: dict[str, Any]) -> dict[str, Any]:
    return {"id": record["id"], "statusCode": 201, "data": record}


def real_waits(waits: list[float]) -> list[float]:
    return [wait for wait in waits if wait >= 1.0]


@responses.activate
def test_requests_carry_bearer_key_and_expand_param(client: DrataClient) -> None:
    responses.get(BASE, json={"id": 42, "providerTypes": ["CUSTOM"], "customResources": []})
    client.get_connection()
    request = responses.calls[0].request
    assert request.headers["Authorization"] == "Bearer test-drata-key"
    assert "expand%5B%5D=customResources" in request.url


def test_session_id_is_valid_and_timestamped() -> None:
    session_id = new_session_id(datetime(2026, 12, 8, 2, 0, 0, tzinfo=UTC))
    assert session_id == "sync-20261208T020000"
    assert re.fullmatch(r"[A-Za-z0-9_-]{3,64}", session_id)
    assert not session_id.startswith("LEGACY_")


def test_resource_schema_selects_the_configured_resource() -> None:
    connection = {
        "providerTypes": ["CUSTOM"],
        "customResources": [{"id": 3, "schema": {"a": 1}}, {"id": 7, "schema": {"b": 2}}],
    }
    assert resource_schema(connection, "7") == {"b": 2}


def test_resource_schema_rejects_missing_resource() -> None:
    connection = {"providerTypes": ["CUSTOM"], "customResources": [{"id": 3, "schema": {}}]}
    with pytest.raises(DrataError, match="resource 7 not found"):
        resource_schema(connection, "7")


def test_resource_schema_rejects_non_custom_connection() -> None:
    with pytest.raises(DrataError, match="not a CUSTOM connection"):
        resource_schema({"providerTypes": ["MDM"], "customResources": []}, "7")


@responses.activate
def test_single_record_is_still_sent_as_an_array(client: DrataClient) -> None:
    responses.post(SESSION, json=[stored(RECORD)])
    client.upload_batch("7", "sync-20261208T020000", [RECORD])
    sent = responses.calls[0].request
    assert json.loads(sent.body) == {"data": [RECORD]}
    assert b" " not in sent.body
    assert sent.headers["Content-Type"] == "application/json"


@responses.activate
def test_single_invalid_record_with_http_201_is_a_failure(
    client: DrataClient, caplog: pytest.LogCaptureFixture
) -> None:
    rejection = {"message": "Schema validation failed for data: [...]", "statusCode": 400}
    responses.post(SESSION, status=201, json={"data": RECORD, "error": rejection})
    with caplog.at_level(logging.ERROR), pytest.raises(DrataError, match="rejected 1 of 1"):
        client.upload_batch("7", "sync-20261208T020000", [RECORD])
    assert "100001" in caplog.text
    assert "Schema validation failed" in caplog.text


@responses.activate
def test_one_bad_item_in_an_array_fails_the_batch_and_names_it(
    client: DrataClient, caplog: pytest.LogCaptureFixture
) -> None:
    other = {"id": "100002", "name": "mac-lt-0077.example.com"}
    bad_item = {"data": other, "error": {"message": "must be string", "statusCode": 400}}
    responses.post(SESSION, status=200, json=[stored(RECORD), bad_item])
    with caplog.at_level(logging.ERROR), pytest.raises(DrataError, match="rejected 1 of 2"):
        client.upload_batch("7", "sync-20261208T020000", [RECORD, other])
    assert "100002" in caplog.text


@responses.activate
def test_item_statuscode_is_not_trusted_over_the_error_key(client: DrataClient) -> None:
    item = {"data": RECORD, "statusCode": 201, "error": {"message": "nope"}}
    responses.post(SESSION, json=[item])
    with pytest.raises(DrataError, match="rejected"):
        client.upload_batch("7", "sync-20261208T020000", [RECORD])


@responses.activate
def test_item_without_id_is_a_failure(client: DrataClient) -> None:
    responses.post(SESSION, json=[{"statusCode": 201}])
    with pytest.raises(DrataError, match="rejected"):
        client.upload_batch("7", "sync-20261208T020000", [RECORD])


@responses.activate
def test_acknowledged_ids_must_match_the_batch(client: DrataClient) -> None:
    responses.post(SESSION, json=[stored({"id": "999", "name": "x"})])
    with pytest.raises(DrataError, match="different record ids"):
        client.upload_batch("7", "sync-20261208T020000", [RECORD])


@responses.activate
def test_missing_acknowledgement_is_a_failure(client: DrataClient) -> None:
    responses.post(SESSION, json=[])
    with pytest.raises(DrataError, match="different record ids"):
        client.upload_batch("7", "sync-20261208T020000", [RECORD])


@responses.activate
@pytest.mark.parametrize("status", [400, 401, 402, 403, 404, 413, 422])
def test_client_errors_are_never_retried(client: DrataClient, status: int) -> None:
    responses.post(SESSION, status=status, json={"statusCode": status, "message": "refused"})
    with pytest.raises(DrataError, match=f"HTTP {status}"):
        client.upload_batch("7", "sync-20261208T020000", [RECORD])
    assert len(responses.calls) == 1


@responses.activate
@pytest.mark.parametrize("status", [409, 429, 502, 503])
def test_transient_statuses_are_retried_with_backoff(
    client: DrataClient, status: int, waits: list[float]
) -> None:
    responses.post(SESSION, status=status, json={"message": "later"})
    responses.post(SESSION, json=[stored(RECORD)])
    client.upload_batch("7", "sync-20261208T020000", [RECORD])
    assert len(responses.calls) == 2
    assert len(real_waits(waits)) == 1


@responses.activate
def test_retries_stop_after_six_tries(client: DrataClient, waits: list[float]) -> None:
    for _ in range(6):
        responses.post(SESSION, status=500, json={"message": "boom"})
    with pytest.raises(DrataError, match="HTTP 500"):
        client.upload_batch("7", "sync-20261208T020000", [RECORD])
    assert len(responses.calls) == 6
    assert len(real_waits(waits)) == 5


@responses.activate
def test_network_failure_is_a_transport_error(client: DrataClient) -> None:
    import requests

    for _ in range(6):
        responses.post(SESSION, body=requests.ConnectionError("refused"))
    with pytest.raises(TransportError):
        client.upload_batch("7", "sync-20261208T020000", [RECORD])


@responses.activate
def test_error_hints_explain_plan_and_permission_failures(client: DrataClient) -> None:
    responses.get(BASE, status=402, json={"message": "feature missing"})
    with pytest.raises(DrataError, match="plan does not include Custom Connections"):
        client.get_connection()


@responses.activate
def test_api_key_never_appears_in_errors(client: DrataClient) -> None:
    responses.get(BASE, status=401, json={"message": "bad key"})
    with pytest.raises(DrataError) as caught:
        client.get_connection()
    assert "test-drata-key" not in str(caught.value)


@responses.activate
def test_total_records_reads_total_count_for_a_session(client: DrataClient) -> None:
    responses.get(RESOURCE + "/records", json={"data": [], "totalCount": 12})
    assert client.total_records("7", "sync-20261208T020000") == 12
    url = responses.calls[0].request.url
    assert "includeTotalCount=true" in url
    assert "sessionId=sync-20261208T020000" in url
    assert "size=1" in url


@responses.activate
def test_total_records_without_session_omits_session_filter(client: DrataClient) -> None:
    responses.get(RESOURCE + "/records", json={"totalCount": 0})
    assert client.total_records("7") == 0
    assert "sessionId" not in responses.calls[0].request.url


@responses.activate
def test_unknown_list_shape_fails_loudly_and_names_keys(client: DrataClient) -> None:
    responses.get(RESOURCE + "/records", json={"items": [], "meta": {}})
    with pytest.raises(DrataError, match=r"totalCount \(got keys \['items', 'meta'\]\)"):
        client.total_records("7")


@responses.activate
def test_in_progress_sessions_are_listed(client: DrataClient) -> None:
    responses.get(RESOURCE + "/sessions", json={"data": [{"sessionId": "sync-a"}]})
    assert client.in_progress_session_ids("7") == ["sync-a"]
    assert "status=IN_PROGRESS" in responses.calls[0].request.url


@responses.activate
def test_unknown_session_list_shape_fails_loudly(client: DrataClient) -> None:
    responses.get(RESOURCE + "/sessions", json=[{"sessionId": "sync-a"}])
    with pytest.raises(DrataError, match="no data array"):
        client.in_progress_session_ids("7")


@responses.activate
def test_complete_and_cancel_post_the_documented_actions(client: DrataClient) -> None:
    responses.post(SESSION + "/actions", json={"sessionId": "sync-20261208T020000"})
    client.complete_session("7", "sync-20261208T020000")
    client.cancel_session("7", "sync-20261208T020000")
    bodies = [json.loads(call.request.body) for call in responses.calls]
    assert bodies == [{"action": "complete"}, {"action": "cancel"}]


@responses.activate
def test_item_with_id_and_error_is_a_failure(client: DrataClient) -> None:
    item = {"id": "100001", "statusCode": 201, "error": {"message": "late failure"}}
    responses.post(SESSION, json=[item])
    with pytest.raises(DrataError, match="rejected 1 of 1"):
        client.upload_batch("7", "sync-20261208T020000", [RECORD])


@responses.activate
@pytest.mark.parametrize("status", [400, 404, 422, 500])
def test_item_with_a_4xx_or_5xx_status_is_a_failure(client: DrataClient, status: int) -> None:
    responses.post(SESSION, json=[{"id": "100001", "statusCode": status}])
    with pytest.raises(DrataError, match="rejected 1 of 1"):
        client.upload_batch("7", "sync-20261208T020000", [RECORD])


@responses.activate
@pytest.mark.parametrize("status", [200, 201])
def test_item_with_a_success_status_is_stored(client: DrataClient, status: int) -> None:
    responses.post(SESSION, json=[{"id": "100001", "statusCode": status}])
    client.upload_batch("7", "sync-20261208T020000", [RECORD])


@responses.activate
def test_numeric_ids_in_the_acknowledgement_match_text_ids(client: DrataClient) -> None:
    responses.post(SESSION, json=[{"id": 100001, "statusCode": 201}])
    client.upload_batch("7", "sync-20261208T020000", [RECORD])


@responses.activate
def test_completion_with_a_non_active_status_fails(client: DrataClient) -> None:
    responses.post(SESSION + "/actions", json={"sessionId": "s", "status": "IN_PROGRESS"})
    with pytest.raises(DrataError, match="completion returned status 'IN_PROGRESS'"):
        client.complete_session("7", "sync-20261208T020000")


@responses.activate
def test_completion_without_a_status_field_is_accepted(client: DrataClient) -> None:
    responses.post(SESSION + "/actions", json={"sessionId": "s"})
    client.complete_session("7", "sync-20261208T020000")


@responses.activate
def test_completion_lock_409_is_retried(client: DrataClient, waits: list[float]) -> None:
    responses.post(SESSION + "/actions", status=409, json={"message": "still completing"})
    responses.post(SESSION + "/actions", json={"status": "ACTIVE"})
    client.complete_session("7", "sync-20261208T020000")
    assert len(responses.calls) == 2
    assert len(real_waits(waits)) == 1


@pytest.mark.parametrize("resources", [None, "x", [None], ["x"], [1]])
def test_malformed_resource_lists_fail_with_a_drata_error(resources: Any) -> None:
    connection = {"providerTypes": ["CUSTOM"], "customResources": resources}
    with pytest.raises(DrataError, match="no customResources list"):
        resource_schema(connection, "7")


@pytest.mark.parametrize("types", [None, 5, "CUSTOM", []])
def test_malformed_provider_types_fail_with_a_drata_error(types: Any) -> None:
    with pytest.raises(DrataError, match="not a CUSTOM connection"):
        resource_schema({"providerTypes": types, "customResources": []}, "7")


@responses.activate
@pytest.mark.parametrize("items", [[{"id": "x"}], [None], ["x"], [{"sessionId": 5}]])
def test_session_items_without_a_session_id_fail_with_a_drata_error(
    client: DrataClient, items: Any
) -> None:
    responses.get(RESOURCE + "/sessions", json={"data": items})
    with pytest.raises(DrataError):
        client.in_progress_session_ids("7")


@responses.activate
@pytest.mark.parametrize("submitted", ["text", ["x"], 5])
def test_rejected_item_with_odd_data_is_still_reported_as_a_drata_error(
    client: DrataClient, submitted: Any
) -> None:
    responses.post(SESSION, json=[{"error": "x", "data": submitted}])
    with pytest.raises(DrataError, match="rejected 1 of 1"):
        client.upload_batch("7", "sync-20261208T020000", [RECORD])


@responses.activate
@pytest.mark.parametrize("status", ["400", "ok", 4.5, True, [400]])
def test_non_integer_item_status_is_treated_as_a_failure(client: DrataClient, status: Any) -> None:
    responses.post(SESSION, json=[{"id": "100001", "statusCode": status}])
    with pytest.raises(DrataError, match="rejected 1 of 1"):
        client.upload_batch("7", "sync-20261208T020000", [RECORD])


@responses.activate
def test_item_without_a_status_is_stored(client: DrataClient) -> None:
    responses.post(SESSION, json=[{"id": "100001"}])
    client.upload_batch("7", "sync-20261208T020000", [RECORD])


@responses.activate
@pytest.mark.parametrize(
    "body", [{"sessionId": "s", "status": "IN_PROGRESS"}, {"ok": True}, "text", 5]
)
def test_a_batch_response_that_is_not_one_result_per_record_fails_clearly(
    client: DrataClient, body: Any
) -> None:
    responses.post(SESSION, json=body)
    with pytest.raises(DrataError, match="not one result per record"):
        client.upload_batch("7", "sync-20261208T020000", [RECORD])


@responses.activate
def test_a_non_json_completion_body_is_accepted_because_http_success_is_the_signal(
    client: DrataClient,
) -> None:
    responses.post(SESSION + "/actions", body="OK")
    client.complete_session("7", "sync-20261208T020000")


@responses.activate
def test_other_endpoints_still_require_json_bodies(client: DrataClient) -> None:
    responses.get(BASE, body="OK")
    with pytest.raises(DrataError, match="not JSON"):
        client.get_connection()


@responses.activate
@pytest.mark.parametrize(
    ("status", "text"),
    [
        (403, "README API key step"),
        (400, "check the session id"),
    ],
)
def test_error_hints_tell_the_operator_what_to_do(
    client: DrataClient, status: int, text: str
) -> None:
    responses.get(BASE, status=status, json={"message": "no"})
    with pytest.raises(DrataError, match=text):
        client.get_connection()
