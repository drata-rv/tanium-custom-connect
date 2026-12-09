import logging
from collections.abc import Callable
from typing import Any

import pytest
import responses

import tanium_drata.payload as payload_module
from fake_drata import TANIUM_URL, FakeDrata
from tanium_drata.config import (
    DrataConfig,
    DrataTarget,
    TaniumConfig,
    load_drata_config,
    load_drata_target,
    load_tanium_config,
)
from tanium_drata.errors import ConnectorError, DrataError, GuardError, SchemaMismatchError
from tanium_drata.payload import DEFAULT_SCHEMA_PATH, load_schema, schema_hash
from tanium_drata.sync import describe_connection, run_dry_run, run_sync

ENDPOINT_IDS = ["100001", "100002", "100003", "100004"]


@pytest.fixture
def schema() -> dict[str, Any]:
    return load_schema(DEFAULT_SCHEMA_PATH)


@pytest.fixture
def configs(
    env: dict[str, str], schema: dict[str, Any]
) -> tuple[TaniumConfig, DrataConfig, DrataTarget]:
    env["DRATA_EXPECTED_SCHEMA_HASH"] = schema_hash(schema)
    return load_tanium_config(env), load_drata_config(env), load_drata_target(env)


@pytest.fixture
def drata(mock_http: responses.RequestsMock, schema: dict[str, Any]) -> FakeDrata:
    fake = FakeDrata(schema)
    fake.install(mock_http)
    return fake


@pytest.fixture
def tanium(mock_http: responses.RequestsMock, load_fixture: Callable[[str], Any]) -> None:
    mock_http.post(TANIUM_URL, json=load_fixture("tanium_endpoints_page1.json"))
    mock_http.post(TANIUM_URL, json=load_fixture("tanium_endpoints_page2_last.json"))


def sync(
    configs: tuple[TaniumConfig, DrataConfig, DrataTarget], accept_shrink: bool = False
) -> int:
    tanium_config, drata_config, target = configs
    return run_sync(tanium_config, drata_config, target, accept_shrink)


def test_happy_path_uploads_every_record_then_completes_once(
    configs: Any, drata: FakeDrata, tanium: None
) -> None:
    assert sync(configs) == len(ENDPOINT_IDS)
    assert [record["id"] for batch in drata.uploads for record in batch] == ENDPOINT_IDS


def test_session_upload_replaces_data_only_through_complete(
    configs: Any, drata: FakeDrata, tanium: None
) -> None:
    sync(configs)
    assert drata.action_names == ["complete"]
    assert drata.completed is not None and drata.completed.startswith("sync-")
    assert drata.direct_posts == 0


def test_small_batches_are_all_staged_before_completion(
    configs: Any, drata: FakeDrata, tanium: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(payload_module, "MAX_BATCH_RECORDS", 1)
    sync(configs)
    assert [len(batch) for batch in drata.uploads] == [1, 1, 1, 1]
    assert drata.action_names == ["complete"]


def test_rejected_record_cancels_the_session_and_never_completes(
    configs: Any, drata: FakeDrata, tanium: None, caplog: pytest.LogCaptureFixture
) -> None:
    drata.reject_ids = {"100002"}
    with caplog.at_level(logging.ERROR), pytest.raises(DrataError, match="rejected 1 of"):
        sync(configs)
    assert drata.action_names == ["cancel"]
    assert drata.completed is None
    assert "100002" in caplog.text


def test_failed_batch_cancels_the_session_and_never_completes(
    configs: Any, drata: FakeDrata, tanium: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(payload_module, "MAX_BATCH_RECORDS", 2)
    drata.fail_uploads_from = 2
    with pytest.raises(DrataError, match="HTTP 400"):
        sync(configs)
    assert len(drata.uploads) == 2
    assert drata.action_names == ["cancel"]
    assert drata.completed is None


def test_persistent_server_error_cancels_the_session(
    configs: Any, drata: FakeDrata, tanium: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(payload_module, "MAX_BATCH_RECORDS", 2)
    drata.fail_uploads_from = 2
    drata.fail_upload_status = 500
    with pytest.raises(DrataError, match="HTTP 500"):
        sync(configs)
    assert len(drata.uploads) == 1 + 6
    assert drata.action_names == ["cancel"]
    assert drata.completed is None


def test_staged_count_mismatch_cancels_and_never_completes(
    configs: Any, drata: FakeDrata, tanium: None
) -> None:
    drata.staged_override = 3
    with pytest.raises(GuardError, match="staged 3 records but 4 were sent"):
        sync(configs)
    assert drata.action_names == ["cancel"]
    assert drata.completed is None


def test_failed_completion_attempts_a_cancel(configs: Any, drata: FakeDrata, tanium: None) -> None:
    drata.fail_complete_with = 422
    with pytest.raises(DrataError, match="HTTP 422"):
        sync(configs)
    assert drata.action_names == ["complete", "cancel"]


def test_failed_cancel_does_not_mask_the_original_error(
    configs: Any, drata: FakeDrata, tanium: None, caplog: pytest.LogCaptureFixture
) -> None:
    drata.reject_ids = {"100001"}
    drata.fail_cancel = True
    with caplog.at_level(logging.ERROR), pytest.raises(DrataError, match="rejected 1 of"):
        sync(configs)
    assert "could not cancel session" in caplog.text


def test_tanium_failure_writes_nothing_to_drata(
    configs: Any, drata: FakeDrata, mock_http: responses.RequestsMock
) -> None:
    for _ in range(3):
        mock_http.post(TANIUM_URL, status=503, body="busy")
    with pytest.raises(ConnectorError, match="HTTP 503"):
        sync(configs)
    assert drata.uploads == []
    assert drata.actions == []


def test_partial_pull_never_reaches_drata(
    configs: Any,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
) -> None:
    mock_http.post(TANIUM_URL, json=load_fixture("tanium_endpoints_page1.json"))
    mock_http.post(TANIUM_URL, json=load_fixture("tanium_error_resource_exhausted.json"))
    with pytest.raises(ConnectorError, match="lower TANIUM_PAGE_SIZE"):
        sync(configs)
    assert drata.uploads == []
    assert drata.actions == []


def test_empty_pull_is_refused_even_when_shrink_is_accepted(
    configs: Any, drata: FakeDrata, mock_http: responses.RequestsMock
) -> None:
    empty = {"data": {"endpoints": {"edges": [], "pageInfo": {"hasNextPage": False}}}}
    mock_http.post(TANIUM_URL, json=empty)
    drata.existing_total = 10
    with pytest.raises(GuardError, match="no endpoints"):
        sync(configs, accept_shrink=True)
    assert drata.uploads == []
    assert drata.actions == []


def test_large_shrink_is_refused_without_the_flag(
    configs: Any, drata: FakeDrata, tanium: None
) -> None:
    drata.existing_total = 100
    with pytest.raises(GuardError, match="--accept-shrink"):
        sync(configs)
    assert drata.uploads == []
    assert drata.actions == []


def test_large_shrink_proceeds_with_the_flag(configs: Any, drata: FakeDrata, tanium: None) -> None:
    drata.existing_total = 100
    assert sync(configs, accept_shrink=True) == len(ENDPOINT_IDS)
    assert drata.completed is not None


def test_small_shrink_is_allowed(configs: Any, drata: FakeDrata, tanium: None) -> None:
    drata.existing_total = 4
    assert sync(configs) == len(ENDPOINT_IDS)


def test_schema_hash_drift_stops_before_tanium_is_called(
    configs: Any, drata: FakeDrata, mock_http: responses.RequestsMock
) -> None:
    drata.schema = {**drata.schema, "required": ["id"]}
    with pytest.raises(SchemaMismatchError, match="differs from DRATA_EXPECTED_SCHEMA_HASH"):
        sync(configs)
    assert [call for call in mock_http.calls if "tanium" in call.request.url] == []
    assert drata.uploads == []


def test_payloads_failing_the_deployed_schema_are_never_uploaded(
    env: dict[str, str], drata: FakeDrata, tanium: None
) -> None:
    drata.schema = {
        **drata.schema,
        "properties": {**drata.schema["properties"], "name": {"type": "number"}},
    }
    env["DRATA_EXPECTED_SCHEMA_HASH"] = schema_hash(drata.schema)
    configs = (load_tanium_config(env), load_drata_config(env), load_drata_target(env))
    with pytest.raises(SchemaMismatchError, match="schema violation"):
        sync(configs)
    assert drata.uploads == []
    assert drata.actions == []


def test_stale_session_from_this_tool_is_canceled_first(
    configs: Any, drata: FakeDrata, tanium: None
) -> None:
    drata.in_progress = ["sync-20200101T000000"]
    sync(configs)
    assert drata.actions[0] == ("sync-20200101T000000", "cancel")
    assert drata.action_names == ["cancel", "complete"]


def test_foreign_session_in_progress_stops_everything(
    configs: Any, drata: FakeDrata, tanium: None
) -> None:
    drata.in_progress = ["manual-upload"]
    with pytest.raises(DrataError, match="not started by this tool"):
        sync(configs)
    assert drata.uploads == []
    assert drata.actions == []


def test_direct_upload_endpoint_is_never_called(
    configs: Any, drata: FakeDrata, tanium: None
) -> None:
    sync(configs)
    assert drata.direct_posts == 0


def test_dry_run_returns_validated_batches_and_never_touches_drata(
    configs: Any, tanium: None, mock_http: responses.RequestsMock
) -> None:
    batches = run_dry_run(configs[0], DEFAULT_SCHEMA_PATH)
    assert [record["id"] for batch in batches for record in batch] == ENDPOINT_IDS
    assert all("drata" not in call.request.url for call in mock_http.calls)


def test_dry_run_fails_on_schema_mismatch(
    configs: Any, tanium: None, tmp_path: Any, schema: dict[str, Any]
) -> None:
    path = tmp_path / "strict.json"
    path.write_text('{"type": "object", "properties": {"id": {"type": "number"}}}')
    with pytest.raises(SchemaMismatchError):
        run_dry_run(configs[0], path)


def test_describe_connection_reports_ids_and_schema_hash(
    configs: Any, drata: FakeDrata, schema: dict[str, Any]
) -> None:
    report = describe_connection(configs[1])
    assert report["connectionId"] == 42
    assert report["resources"] == [
        {"id": 7, "name": "Example Devices", "schemaSha256": schema_hash(schema)}
    ]
    assert drata.actions == []
    assert drata.uploads == []
