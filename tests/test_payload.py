import json
from pathlib import Path

import pytest

from tanium_drata import payload as payload_module
from tanium_drata.errors import ConfigError, GuardError, SchemaMismatchError
from tanium_drata.payload import (
    assert_unique_ids,
    batches,
    load_schema,
    schema_hash,
    to_json,
    validate_payloads,
)

SCHEMA = {
    "type": "object",
    "properties": {"id": {"type": "string"}, "name": {"type": "string"}},
    "required": ["id", "name"],
    "additionalProperties": True,
}


def record(number: int, **extra: str) -> dict[str, str]:
    return {"id": str(number), "name": f"host-{number}.example.com", **extra}


def test_hash_ignores_key_order_and_whitespace() -> None:
    reordered = {
        "additionalProperties": True,
        "required": ["id", "name"],
        "properties": {"name": {"type": "string"}, "id": {"type": "string"}},
        "type": "object",
    }
    assert schema_hash(SCHEMA) == schema_hash(reordered)
    assert len(schema_hash(SCHEMA)) == 64


def test_hash_changes_when_schema_changes() -> None:
    changed = {**SCHEMA, "required": ["id"]}
    assert schema_hash(SCHEMA) != schema_hash(changed)


def test_valid_payloads_pass() -> None:
    validate_payloads([record(1), record(2, extra="kept")], SCHEMA)


def test_violations_fail_and_name_the_record() -> None:
    bad = {"id": 7, "name": "x"}
    with pytest.raises(SchemaMismatchError, match="1 schema violation"):
        validate_payloads([record(1), bad], SCHEMA)


def test_failing_payloads_are_never_modified() -> None:
    bad = {"id": "7", "name": 5}
    snapshot = json.dumps(bad)
    with pytest.raises(SchemaMismatchError):
        validate_payloads([bad], SCHEMA)
    assert json.dumps(bad) == snapshot


def test_invalid_schema_is_reported() -> None:
    with pytest.raises(SchemaMismatchError, match="not valid draft-07"):
        validate_payloads([record(1)], {"type": "nonsense"})


def test_duplicate_ids_fail() -> None:
    with pytest.raises(SchemaMismatchError, match="duplicate record ids: 1"):
        assert_unique_ids([record(1), record(2), record(1)])


def test_unique_ids_pass() -> None:
    assert_unique_ids([record(1), record(2)])


def test_batches_split_by_record_count(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(payload_module, "MAX_BATCH_RECORDS", 3)
    sizes = [len(batch) for batch in batches([record(n) for n in range(7)])]
    assert sizes == [3, 3, 1]


def test_batches_split_by_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    one = len(to_json(record(1)).encode()) + 1
    monkeypatch.setattr(payload_module, "MAX_BATCH_BYTES", 2 * one + 2)
    sizes = [len(batch) for batch in batches([record(n) for n in range(5)])]
    assert sizes == [2, 2, 1]


def test_every_batch_stays_under_the_byte_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(payload_module, "MAX_BATCH_BYTES", 400)
    for batch in batches([record(n, note="x" * 20) for n in range(40)]):
        assert len(to_json(batch).encode()) <= 400


def test_single_record_over_the_limit_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(payload_module, "MAX_BATCH_BYTES", 50)
    with pytest.raises(GuardError, match="over the batch limit"):
        list(batches([record(1, note="x" * 100)]))


def test_no_payloads_yield_no_batches() -> None:
    assert list(batches([])) == []


def test_batches_preserve_order_and_content() -> None:
    payloads = [record(n) for n in range(1200)]
    flat = [item for batch in batches(payloads) for item in batch]
    assert flat == payloads


def test_load_schema_reads_json(tmp_path: Path) -> None:
    path = tmp_path / "schema.json"
    path.write_text(json.dumps(SCHEMA))
    assert load_schema(path) == SCHEMA


def test_load_schema_reports_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read JSON schema"):
        load_schema(tmp_path / "absent.json")
