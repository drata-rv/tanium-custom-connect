import json
import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import responses

import tanium_drata.payload as payload_module
from fake_drata import BASE, TANIUM_URL, FakeDrata
from gateway import serve_gateway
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
from tanium_drata.sync import describe_connection, empty_posture_fields, run_dry_run, run_sync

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
    with pytest.raises(ConnectorError, match="lower the page size"):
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
    assert mock_http.calls
    assert all(call.request.url == TANIUM_URL for call in mock_http.calls)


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
        {
            "id": 7,
            "name": "Example Devices",
            "schemaSha256": schema_hash(schema),
            "recordCount": 0,
            "inProgressSessions": [],
        }
    ]
    assert drata.actions == []
    assert drata.uploads == []


def with_extra_sensor(env: dict[str, str], schema: dict[str, Any], **settings: str) -> Any:
    env["TANIUM_SENSOR_AUTO_UPDATE"] = "Example Auto Update Policy"
    env.update(settings)
    env["DRATA_EXPECTED_SCHEMA_HASH"] = schema_hash(schema)
    return load_tanium_config(env), load_drata_config(env), load_drata_target(env)


def test_sensor_field_null_on_every_endpoint_is_refused_and_nothing_is_written(
    env: dict[str, str], schema: dict[str, Any], drata: FakeDrata, tanium: None
) -> None:
    configs = with_extra_sensor(env, schema)
    with pytest.raises(GuardError, match="no data for osAutoUpdate on all 4 endpoints"):
        sync(configs)
    assert drata.uploads == []
    assert drata.actions == []


def test_empty_field_can_be_acknowledged_in_configuration(
    env: dict[str, str], schema: dict[str, Any], drata: FakeDrata, tanium: None
) -> None:
    configs = with_extra_sensor(env, schema, TANIUM_ALLOW_EMPTY_FIELDS="osAutoUpdate")
    assert sync(configs) == len(ENDPOINT_IDS)
    assert drata.completed is not None


def test_unconfigured_sensor_fields_are_not_treated_as_empty(
    configs: Any, drata: FakeDrata, tanium: None
) -> None:
    assert sync(configs) == len(ENDPOINT_IDS)


def test_empty_fields_are_listed_by_name(env: dict[str, str], schema: dict[str, Any]) -> None:
    tanium_config = with_extra_sensor(env, schema)[0]
    payloads = [
        {
            "osAutoUpdate": None,
            "firewallStatus": ["x"],
            "diskEncryptionStatus": ["x"],
            "screenSaverActive": None,
            "antivirusRegistered": ["x"],
            "screenLockTimeout": None,
            "isEncrypted": None,
            "primaryUser": {"name": None, "email": "a@example.com"},
            "sentinel": {"windowsDefender": {"installed": None, "healthy": None}},
        }
    ]
    assert empty_posture_fields(payloads, tanium_config) == [
        "screenSaverActive",
        "osAutoUpdate",
        "isEncrypted",
        "sentinel",
    ]


def test_dry_run_warns_about_empty_fields_but_still_returns_the_payload(
    env: dict[str, str], schema: dict[str, Any], tanium: None, caplog: pytest.LogCaptureFixture
) -> None:
    tanium_config = with_extra_sensor(env, schema)[0]
    with caplog.at_level(logging.WARNING):
        batches = run_dry_run(tanium_config, DEFAULT_SCHEMA_PATH)
    assert len(batches[0]) == len(ENDPOINT_IDS)
    assert "osAutoUpdate has no data on any endpoint" in caplog.text


def test_oversize_record_fails_before_any_session_is_opened(
    configs: Any, drata: FakeDrata, tanium: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(payload_module, "MAX_BATCH_BYTES", 200)
    with pytest.raises(GuardError, match="over the batch limit"):
        sync(configs)
    assert drata.uploads == []
    assert drata.actions == []


def test_interrupt_during_upload_cancels_the_session(
    configs: Any, drata: FakeDrata, tanium: None
) -> None:
    drata.interrupt_on_upload = True
    with pytest.raises(KeyboardInterrupt):
        sync(configs)
    assert drata.action_names == ["cancel"]
    assert drata.completed is None


def test_completion_lock_that_never_clears_fails_and_cancels(
    configs: Any, drata: FakeDrata, tanium: None
) -> None:
    drata.fail_complete_with = 409
    with pytest.raises(DrataError, match=r"HTTP 409.*check the data in Drata"):
        sync(configs)
    assert drata.action_names == ["complete"] * 6 + ["cancel"]


def test_a_non_json_completion_body_still_counts_as_success(
    configs: Any, drata: FakeDrata, tanium: None
) -> None:
    drata.complete_raw_body = "<html>gateway</html>"
    assert sync(configs) == len(ENDPOINT_IDS)
    assert drata.action_names == ["complete"]


def test_failed_completion_is_canceled_with_an_accurate_message(
    configs: Any, drata: FakeDrata, tanium: None, caplog: pytest.LogCaptureFixture
) -> None:
    drata.fail_complete_with = 422
    with caplog.at_level(logging.WARNING), pytest.raises(DrataError, match="HTTP 422"):
        sync(configs)
    assert "canceled after a failed completion" in caplog.text
    assert "live Drata data untouched" not in caplog.text


def test_failure_before_completion_still_says_live_data_is_untouched(
    configs: Any, drata: FakeDrata, tanium: None, caplog: pytest.LogCaptureFixture
) -> None:
    drata.reject_ids = {"100001"}
    with caplog.at_level(logging.WARNING), pytest.raises(DrataError):
        sync(configs)
    assert "live Drata data untouched" in caplog.text


def test_a_failed_cancel_after_a_failed_completion_says_it_may_have_completed(
    configs: Any, drata: FakeDrata, tanium: None, caplog: pytest.LogCaptureFixture
) -> None:
    drata.fail_complete_with = 422
    drata.fail_cancel = True
    with caplog.at_level(logging.ERROR), pytest.raises(DrataError):
        sync(configs)
    assert "maybe already completed" in caplog.text


def test_non_active_completion_status_cancels(configs: Any, drata: FakeDrata, tanium: None) -> None:
    drata.complete_status = "IN_PROGRESS"
    with pytest.raises(DrataError, match="completion returned status"):
        sync(configs)
    assert drata.action_names == ["complete", "cancel"]


def test_describe_connection_fails_clearly_without_resources(
    configs: Any, mock_http: responses.RequestsMock
) -> None:
    mock_http.get(BASE, json={"id": 42, "providerTypes": ["CUSTOM"]})
    with pytest.raises(DrataError, match="no customResources list"):
        describe_connection(configs[1])


def serve_changed(
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
    change: Callable[[dict[str, Any]], None],
) -> None:
    for name in ("tanium_endpoints_page1.json", "tanium_endpoints_page2_last.json"):
        page = load_fixture(name)
        for edge in page["data"]["endpoints"]["edges"]:
            change(edge["node"])
        mock_http.post(TANIUM_URL, json=page)


def test_is_encrypted_null_everywhere_is_refused(
    configs: Any,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
) -> None:
    serve_changed(mock_http, load_fixture, lambda node: node.update(isEncrypted=None))
    with pytest.raises(GuardError, match="no data for isEncrypted on all 4 endpoints"):
        sync(configs)
    assert drata.actions == []


def test_primary_user_empty_everywhere_is_refused(
    configs: Any,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
) -> None:
    serve_changed(mock_http, load_fixture, lambda node: node.update(primaryUser=None))
    with pytest.raises(GuardError, match="no data for primaryUser"):
        sync(configs)


def test_skipping_a_group_removes_it_from_the_guard_and_the_query(
    env: dict[str, str],
    schema: dict[str, Any],
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
) -> None:
    def drop(node: dict[str, Any]) -> None:
        node.pop("isEncrypted", None)
        node.pop("sentinel", None)

    serve_changed(mock_http, load_fixture, drop)
    env["TANIUM_SKIP_FIELDS"] = "isEncrypted,sentinel"
    configs = with_extra_sensor(env, schema, TANIUM_ALLOW_EMPTY_FIELDS="osAutoUpdate")
    assert sync(configs) == len(ENDPOINT_IDS)
    assert "isEncrypted" not in json.loads(mock_http.calls[1].request.body)["query"]


def test_a_group_can_be_acknowledged_as_empty(
    env: dict[str, str],
    schema: dict[str, Any],
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
) -> None:
    serve_changed(mock_http, load_fixture, lambda node: node.update(isEncrypted=None))
    env["TANIUM_ALLOW_EMPTY_FIELDS"] = "isEncrypted"
    env["DRATA_EXPECTED_SCHEMA_HASH"] = schema_hash(schema)
    configs = (load_tanium_config(env), load_drata_config(env), load_drata_target(env))
    assert sync(configs) == len(ENDPOINT_IDS)


def test_an_empty_pull_hints_at_computer_groups_and_dry_run_fails_too(
    configs: Any, drata: FakeDrata, mock_http: responses.RequestsMock
) -> None:
    empty = {"data": {"endpoints": {"edges": [], "pageInfo": {"hasNextPage": False}}}}
    mock_http.post(TANIUM_URL, json=empty)
    mock_http.post(TANIUM_URL, json=empty)
    with pytest.raises(GuardError, match="computer groups"):
        run_dry_run(configs[0], DEFAULT_SCHEMA_PATH)
    with pytest.raises(GuardError, match="computer groups"):
        sync(configs)


def test_bootstrap_does_not_probe_resources_without_an_id_or_schema(
    configs: Any, mock_http: responses.RequestsMock, schema: dict[str, Any]
) -> None:
    connection = {
        "id": 42,
        "providerTypes": ["CUSTOM"],
        "customResources": [{"name": "no id", "schema": schema}, {"id": 8, "name": "no schema"}],
    }
    mock_http.get(BASE, json=connection)
    report = describe_connection(configs[1])
    assert [r["recordCount"] for r in report["resources"]] == [None, None]
    assert len(mock_http.calls) == 1


@pytest.mark.parametrize("resources", [None, [None], ["x"]])
def test_bootstrap_rejects_malformed_resource_lists(
    configs: Any, mock_http: responses.RequestsMock, resources: Any
) -> None:
    mock_http.get(BASE, json={"id": 42, "providerTypes": ["CUSTOM"], "customResources": resources})
    with pytest.raises(DrataError, match="no customResources list"):
        describe_connection(configs[1])


ALL_MODULES = "software,comply,vulnerabilities,patch"


def cis_configs(
    env: dict[str, str],
    schema: dict[str, Any],
    tmp_path: Path,
    modules: str = ALL_MODULES,
    **more: str,
) -> Any:
    software = tmp_path / "software.json"
    rules = tmp_path / "rules.json"
    software.write_text('{"unauthorized": ["^torrent"]}')
    rules.write_text('{"logging": ["audit"]}')
    env["TANIUM_MODULES"] = modules
    if "software" in modules:
        env["TANIUM_SOFTWARE_GROUPS_FILE"] = str(software)
    if "comply" in modules:
        env["TANIUM_RULE_GROUPS_FILE"] = str(rules)
    env.update(more)
    env["DRATA_EXPECTED_SCHEMA_HASH"] = schema_hash(schema)
    return load_tanium_config(env), load_drata_config(env), load_drata_target(env)


def uploaded(drata: FakeDrata) -> dict[str, dict[str, Any]]:
    return {record["id"]: record for batch in drata.uploads for record in batch}


def test_every_module_runs_its_own_pass_and_reaches_drata_in_one_record_per_endpoint(
    env: dict[str, str],
    schema: dict[str, Any],
    tmp_path: Path,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
) -> None:
    operations = serve_gateway(mock_http, load_fixture)
    assert sync(cis_configs(env, schema, tmp_path)) == len(ENDPOINT_IDS)
    assert operations == ["endpointInventory"] * 2 + ["endpointSoftware"] * 2 + ["endpointFindings"]
    record = uploaded(drata)["100001"]
    assert record["installedSoftwareCount"] == 3
    assert record["complyFailCount"] == 2
    assert record["vulnCriticalCount"] == 1
    assert record["patchApplicableCount"] == 3
    assert record["softwareGroups"][0]["items"] == ["Torrent Client 3.1"]
    assert drata.completed is not None


@pytest.mark.parametrize(
    ("modules", "passes"),
    [
        ("software", ["endpointInventory"] * 2 + ["endpointSoftware"] * 2),
        ("comply", ["endpointInventory"] * 2 + ["endpointFindings"]),
        ("vulnerabilities", ["endpointInventory"] * 2 + ["endpointFindings"]),
        ("patch", ["endpointInventory"] * 2),
    ],
)
def test_only_the_passes_for_enabled_modules_run(
    env: dict[str, str],
    schema: dict[str, Any],
    tmp_path: Path,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
    modules: str,
    passes: list[str],
) -> None:
    operations = serve_gateway(mock_http, load_fixture)
    sync(cis_configs(env, schema, tmp_path, modules))
    assert operations == passes


def test_a_comply_only_run_leaves_the_other_modules_null(
    env: dict[str, str],
    schema: dict[str, Any],
    tmp_path: Path,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
) -> None:
    serve_gateway(mock_http, load_fixture)
    sync(cis_configs(env, schema, tmp_path, "comply"))
    record = uploaded(drata)["100001"]
    assert record["complyFailCount"] == 2
    assert record["installedSoftware"] is None
    assert record["vulnCriticalCount"] is None
    assert record["patchHasAged"] is None


def test_an_endpoint_without_findings_still_syncs_with_null_fields(
    env: dict[str, str],
    schema: dict[str, Any],
    tmp_path: Path,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
) -> None:
    serve_gateway(mock_http, load_fixture)
    sync(cis_configs(env, schema, tmp_path))
    assert uploaded(drata)["100003"]["complyFailCount"] is None
    assert uploaded(drata)["100003"]["installedSoftwareCount"] == 1


def test_endpoints_seen_only_in_a_later_pass_are_ignored_with_a_warning(
    env: dict[str, str],
    schema: dict[str, Any],
    tmp_path: Path,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    serve_gateway(mock_http, load_fixture)
    with caplog.at_level(logging.WARNING):
        sync(cis_configs(env, schema, tmp_path))
    assert "findings pass: 1 endpoints are not in the base pass and were ignored" in caplog.text
    assert "999999" not in uploaded(drata)


def test_missing_patch_sensor_output_everywhere_is_refused_before_anything_is_written(
    env: dict[str, str],
    schema: dict[str, Any],
    tmp_path: Path,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
) -> None:
    serve_gateway(mock_http, load_fixture, patch=False)
    with pytest.raises(GuardError, match=r"patchApplicableCount.*patchHasAged"):
        sync(cis_configs(env, schema, tmp_path, "patch"))
    assert drata.uploads == []
    assert drata.actions == []


def test_a_module_field_with_no_data_anywhere_can_be_acknowledged(
    env: dict[str, str],
    schema: dict[str, Any],
    tmp_path: Path,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
) -> None:
    serve_gateway(mock_http, load_fixture, patch=False)
    allowed = (
        "patchApplicablePatchCount,patchHasAgedApplicablePatches,patchListCompliance,"
        "patchApplicableCount,patchHasAged"
    )
    configs = cis_configs(env, schema, tmp_path, "patch", TANIUM_ALLOW_EMPTY_FIELDS=allowed)
    assert sync(configs) == len(ENDPOINT_IDS)


def test_no_scan_dates_anywhere_is_refused_for_comply(
    env: dict[str, str],
    schema: dict[str, Any],
    tmp_path: Path,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
) -> None:
    serve_gateway(mock_http, load_fixture)
    configs = cis_configs(
        env, schema, tmp_path, "comply", TANIUM_FINDING_FIELDS='{"complianceScanDate": null}'
    )
    with pytest.raises(GuardError, match="complyLastScan"):
        sync(configs)
    assert drata.actions == []


def test_the_run_logs_the_size_of_the_records_it_builds(
    env: dict[str, str],
    schema: dict[str, Any],
    tmp_path: Path,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    serve_gateway(mock_http, load_fixture)
    with caplog.at_level(logging.INFO):
        sync(cis_configs(env, schema, tmp_path))
    assert "record size bytes: median" in caplog.text


def test_a_dry_run_with_modules_returns_the_evidence_and_validates_it(
    env: dict[str, str],
    schema: dict[str, Any],
    tmp_path: Path,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
) -> None:
    serve_gateway(mock_http, load_fixture)
    tanium_config = cis_configs(env, schema, tmp_path)[0]
    batches = run_dry_run(tanium_config, DEFAULT_SCHEMA_PATH)
    first = batches[0][0]
    assert first["vulnCriticalCount"] == 1
    assert first["complyRuleGroups"][0]["group"] == "logging"


def test_a_rejected_findings_record_still_cancels_the_session(
    env: dict[str, str],
    schema: dict[str, Any],
    tmp_path: Path,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
) -> None:
    serve_gateway(mock_http, load_fixture)
    drata.reject_ids = {"100001"}
    with pytest.raises(DrataError, match="rejected"):
        sync(cis_configs(env, schema, tmp_path))
    assert drata.action_names == ["cancel"]
    assert drata.completed is None


def test_an_unrecognized_fail_state_is_reported_with_the_states_actually_seen(
    env: dict[str, str],
    schema: dict[str, Any],
    tmp_path: Path,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    serve_gateway(mock_http, load_fixture)
    configs = cis_configs(env, schema, tmp_path, "comply", TANIUM_COMPLY_FAIL_STATE="Failed")
    with caplog.at_level(logging.WARNING):
        sync(configs)
    assert "no finding has state 'Failed'" in caplog.text
    assert "['fail', 'pass']" in caplog.text


def test_a_matching_fail_state_is_not_reported(
    env: dict[str, str],
    schema: dict[str, Any],
    tmp_path: Path,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    serve_gateway(mock_http, load_fixture)
    with caplog.at_level(logging.WARNING):
        sync(cis_configs(env, schema, tmp_path, "comply"))
    assert "no finding has state" not in caplog.text


def test_unrecognized_severities_are_reported_by_name(
    env: dict[str, str],
    schema: dict[str, Any],
    tmp_path: Path,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    def load(name: str) -> Any:
        page = load_fixture(name)
        if name == "tanium_findings_page.json":
            for edge in page["data"]["endpoints"]["edges"]:
                for row in (edge["node"]["compliance"] or {}).get("cveFindings", []):
                    row["severity"] = "Important"
        return page

    serve_gateway(mock_http, load)
    with caplog.at_level(logging.WARNING):
        sync(cis_configs(env, schema, tmp_path, "vulnerabilities"))
    assert "severities counted as other" in caplog.text
    assert "Important" in caplog.text


def test_zero_applications_everywhere_is_refused_as_no_data(
    env: dict[str, str],
    schema: dict[str, Any],
    tmp_path: Path,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
) -> None:
    def empty(page: dict[str, Any]) -> dict[str, Any]:
        for edge in page["data"]["endpoints"]["edges"]:
            edge["node"]["installedApplications"] = []
        return page

    def load(name: str) -> Any:
        page = load_fixture(name)
        return empty(page) if name.startswith("tanium_software") else page

    serve_gateway(mock_http, load)
    with pytest.raises(GuardError, match="installedSoftwareCount"):
        sync(cis_configs(env, schema, tmp_path, "software"))
    assert drata.actions == []


def test_a_fleet_with_no_vulnerabilities_and_no_scan_dates_still_syncs(
    env: dict[str, str],
    schema: dict[str, Any],
    tmp_path: Path,
    drata: FakeDrata,
    mock_http: responses.RequestsMock,
    load_fixture: Callable[[str], Any],
) -> None:
    def clean(name: str) -> Any:
        page = load_fixture(name)
        if name == "tanium_findings_page.json":
            for edge in page["data"]["endpoints"]["edges"]:
                container = edge["node"]["compliance"]
                if container:
                    container["cveFindings"] = []
        return page

    serve_gateway(mock_http, clean)
    assert sync(cis_configs(env, schema, tmp_path, "vulnerabilities")) == len(ENDPOINT_IDS)
    assert uploaded(drata)["100001"]["vulnFindingCount"] == 0
    assert uploaded(drata)["100001"]["vulnLastScan"] is None
