import hashlib
import json
import logging
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator
from jsonschema.exceptions import SchemaError, ValidationError

from tanium_drata.errors import ConfigError, GuardError, SchemaMismatchError

logger = logging.getLogger(__name__)

MAX_BATCH_RECORDS = 500
MAX_BATCH_BYTES = 4_500_000
MAX_LOGGED_FAILURES = 20
DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parents[2] / "schema" / "device.schema.json"

Payload = dict[str, Any]


def to_json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"))


def schema_hash(schema: Mapping[str, Any]) -> str:
    canonical = json.dumps(schema, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def load_schema(path: Path) -> dict[str, Any]:
    try:
        schema: dict[str, Any] = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read JSON schema at {path}: {exc}") from exc
    return schema


def validate_payloads(payloads: Sequence[Payload], schema: Mapping[str, Any]) -> None:
    try:
        Draft7Validator.check_schema(schema)
    except SchemaError as exc:
        raise SchemaMismatchError(f"schema is not valid draft-07: {exc.message}") from exc
    validator = Draft7Validator(schema)
    failures = [
        _describe_violation(payload, error)
        for payload in payloads
        for error in validator.iter_errors(payload)
    ]
    if failures:
        for failure in failures[:MAX_LOGGED_FAILURES]:
            logger.error("schema violation: %s", failure)
        raise SchemaMismatchError(
            f"{len(failures)} schema violation(s); the schema and the mapper disagree, "
            "fix the schema in the Drata UI or the mapper, never the payload"
        )


def _describe_violation(payload: Payload, error: ValidationError) -> str:
    location = "/".join(str(part) for part in error.absolute_path)
    return f"record {payload.get('id')!r} at /{location}: {error.message}"


def assert_unique_ids(payloads: Sequence[Payload]) -> None:
    counts = Counter(payload["id"] for payload in payloads)
    duplicates = sorted(record_id for record_id, count in counts.items() if count > 1)
    if duplicates:
        raise SchemaMismatchError(f"duplicate record ids: {', '.join(duplicates[:10])}")


def batches(payloads: Sequence[Payload]) -> Iterator[list[Payload]]:
    batch: list[Payload] = []
    size = 2
    for payload in payloads:
        item_size = len(to_json(payload).encode()) + 1
        if item_size + 2 > MAX_BATCH_BYTES:
            raise GuardError(f"record {payload['id']!r} is {item_size} bytes, over the batch limit")
        if batch and (len(batch) >= MAX_BATCH_RECORDS or size + item_size > MAX_BATCH_BYTES):
            yield batch
            batch, size = [], 2
        batch.append(payload)
        size += item_size
    if batch:
        yield batch
