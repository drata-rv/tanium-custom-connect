import json
import logging
import os
from collections.abc import Callable
from typing import Any

import pytest
import responses

from fake_drata import TANIUM_URL, FakeDrata
from tanium_drata.cli import EXIT_FAILURE, EXIT_OK, EXIT_USAGE, main
from tanium_drata.payload import DEFAULT_SCHEMA_PATH, load_schema, schema_hash


@pytest.fixture
def schema() -> dict[str, Any]:
    return load_schema(DEFAULT_SCHEMA_PATH)


@pytest.fixture
def live_env(
    monkeypatch: pytest.MonkeyPatch, env: dict[str, str], schema: dict[str, Any]
) -> dict[str, str]:
    env["DRATA_EXPECTED_SCHEMA_HASH"] = schema_hash(schema)
    monkeypatch.setattr(os, "environ", env)
    return env


@pytest.fixture
def tanium(mock_http: responses.RequestsMock, load_fixture: Callable[[str], Any]) -> None:
    mock_http.post(TANIUM_URL, json=load_fixture("tanium_endpoints_page1.json"))
    mock_http.post(TANIUM_URL, json=load_fixture("tanium_endpoints_page2_last.json"))


def test_dry_run_prints_one_envelope_per_batch_and_calls_no_drata_endpoint(
    live_env: dict[str, str],
    tanium: None,
    mock_http: responses.RequestsMock,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--dry-run"]) == EXIT_OK
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 1
    envelope = json.loads(lines[0])
    assert [record["id"] for record in envelope["data"]] == ["100001", "100002", "100003", "100004"]
    assert all("drata" not in call.request.url for call in mock_http.calls)


def test_dry_run_needs_no_drata_variables(
    monkeypatch: pytest.MonkeyPatch, env: dict[str, str], tanium: None
) -> None:
    tanium_only = {key: value for key, value in env.items() if key.startswith("TANIUM_")}
    monkeypatch.setattr(os, "environ", tanium_only)
    assert main(["--dry-run"]) == EXIT_OK


def test_default_command_is_sync(
    live_env: dict[str, str],
    tanium: None,
    mock_http: responses.RequestsMock,
    schema: dict[str, Any],
) -> None:
    drata = FakeDrata(schema)
    drata.install(mock_http)
    assert main([]) == EXIT_OK
    assert drata.completed is not None


def test_bootstrap_prints_ids_and_schema_hash(
    live_env: dict[str, str],
    mock_http: responses.RequestsMock,
    schema: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
) -> None:
    FakeDrata(schema).install(mock_http)
    assert main(["bootstrap"]) == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["resources"][0]["schemaSha256"] == schema_hash(schema)


def test_bootstrap_never_writes(
    live_env: dict[str, str], mock_http: responses.RequestsMock, schema: dict[str, Any]
) -> None:
    drata = FakeDrata(schema)
    drata.install(mock_http)
    main(["bootstrap"])
    assert {call.request.method for call in mock_http.calls} == {"GET"}


def test_missing_configuration_exits_with_usage_code(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(os, "environ", {})
    with caplog.at_level(logging.ERROR):
        assert main([]) == EXIT_USAGE
    assert "missing environment variables" in caplog.text


def test_failure_exits_non_zero_and_leaves_drata_untouched(
    live_env: dict[str, str],
    mock_http: responses.RequestsMock,
    schema: dict[str, Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    drata = FakeDrata(schema)
    drata.install(mock_http)
    mock_http.post(TANIUM_URL, status=401, body="denied")
    with caplog.at_level(logging.ERROR):
        assert main([]) == EXIT_FAILURE
    assert "rejected the API token" in caplog.text
    assert drata.actions == []


def test_rejected_records_exit_non_zero_with_session_canceled(
    live_env: dict[str, str],
    tanium: None,
    mock_http: responses.RequestsMock,
    schema: dict[str, Any],
) -> None:
    drata = FakeDrata(schema)
    drata.install(mock_http)
    drata.reject_ids = {"100001"}
    assert main([]) == EXIT_FAILURE
    assert drata.action_names == ["cancel"]


@pytest.mark.parametrize(
    "argv",
    [
        ["bootstrap", "--dry-run"],
        ["bootstrap", "--accept-shrink"],
        ["--dry-run", "--accept-shrink"],
    ],
)
def test_conflicting_options_are_usage_errors(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        main(argv)
    assert caught.value.code == EXIT_USAGE


def test_secrets_are_never_logged(
    live_env: dict[str, str],
    tanium: None,
    mock_http: responses.RequestsMock,
    schema: dict[str, Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    FakeDrata(schema).install(mock_http)
    with caplog.at_level(logging.DEBUG):
        main(["-v"])
    assert "token-test-0001" not in caplog.text
    assert "test-drata-key" not in caplog.text
