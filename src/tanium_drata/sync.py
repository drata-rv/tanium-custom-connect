import logging
from pathlib import Path
from typing import Any

from tanium_drata.config import OPTIONAL_FIELD_GROUPS, DrataConfig, DrataTarget, TaniumConfig
from tanium_drata.drata import (
    SESSION_PREFIX,
    DrataClient,
    custom_resources,
    new_session_id,
    resource_schema,
)
from tanium_drata.errors import ConnectorError, DrataError, GuardError, SchemaMismatchError
from tanium_drata.mapping import map_endpoints
from tanium_drata.payload import (
    Payload,
    batches,
    load_schema,
    schema_hash,
    validate_payloads,
)
from tanium_drata.tanium import TaniumClient

logger = logging.getLogger(__name__)

MIN_SHRINK_RATIO = 0.90


def collect_payloads(config: TaniumConfig) -> list[Payload]:
    nodes = TaniumClient(config).fetch_endpoint_nodes()
    records = map_endpoints(nodes, config.sensors, config.skip_fields)
    return [record.to_payload() for record in records]


def empty_posture_fields(payloads: list[Payload], config: TaniumConfig) -> list[str]:
    guarded = [name for name, sensor in config.sensors.by_field().items() if sensor]
    guarded += sorted(OPTIONAL_FIELD_GROUPS - config.skip_fields)
    return [
        field_name
        for field_name in guarded
        if field_name not in config.allow_empty_fields
        and all(_has_no_data(payload[field_name]) for payload in payloads)
    ]


def _has_no_data(value: Any) -> bool:
    if isinstance(value, dict):
        return all(_has_no_data(item) for item in value.values())
    return value is None


def run_dry_run(config: TaniumConfig, schema_path: Path) -> list[list[Payload]]:
    payloads = collect_payloads(config)
    _require_endpoints(len(payloads))
    validate_payloads(payloads, load_schema(schema_path))
    for field_name in empty_posture_fields(payloads, config):
        logger.warning(
            "%s has no data on any endpoint; a real sync would refuse to run", field_name
        )
    return list(batches(payloads))


def describe_connection(config: DrataConfig) -> dict[str, Any]:
    drata = DrataClient(config)
    connection = drata.get_connection()
    resources = [_describe_resource(drata, resource) for resource in custom_resources(connection)]
    return {
        "connectionId": connection.get("id"),
        "name": connection.get("clientAlias"),
        "providerTypes": connection.get("providerTypes"),
        "resources": resources,
    }


def _describe_resource(drata: DrataClient, resource: dict[str, Any]) -> dict[str, Any]:
    resource_id = resource.get("id")
    schema = resource.get("schema")
    report: dict[str, Any] = {
        "id": resource_id,
        "name": resource.get("name"),
        "schemaSha256": schema_hash(schema) if schema else None,
        "recordCount": None,
        "inProgressSessions": None,
    }
    if resource_id is not None and schema:
        report["recordCount"] = drata.total_records(str(resource_id))
        report["inProgressSessions"] = drata.in_progress_session_ids(str(resource_id))
    return report


def run_sync(
    tanium_config: TaniumConfig,
    drata_config: DrataConfig,
    target: DrataTarget,
    accept_shrink: bool = False,
) -> int:
    drata = DrataClient(drata_config)
    schema = _check_deployed_schema(drata, target)
    payloads = collect_payloads(tanium_config)
    validate_payloads(payloads, schema)
    all_batches = list(batches(payloads))
    existing = drata.total_records(target.resource_id)
    _check_wipe_guard(len(payloads), existing, accept_shrink)
    _check_posture_coverage(payloads, tanium_config)
    _cancel_stale_sessions(drata, target.resource_id)
    session_id = _upload_and_complete(drata, target.resource_id, all_batches, len(payloads))
    logger.info("session %s completed with %d records", session_id, len(payloads))
    return len(payloads)


def _check_deployed_schema(drata: DrataClient, target: DrataTarget) -> dict[str, Any]:
    schema = resource_schema(drata.get_connection(), target.resource_id)
    deployed = schema_hash(schema)
    if deployed != target.expected_schema_hash:
        raise SchemaMismatchError(
            f"deployed schema hash {deployed} differs from DRATA_EXPECTED_SCHEMA_HASH; "
            "a human must review the schema change in Drata, then update the variable"
        )
    return schema


def _require_endpoints(count: int) -> None:
    if count == 0:
        raise GuardError(
            "Tanium returned no endpoints; the token's persona may lack computer groups "
            "(Tanium only shows endpoints in the persona's groups). Nothing was sent to Drata"
        )


def _check_wipe_guard(new_count: int, existing_count: int, accept_shrink: bool) -> None:
    _require_endpoints(new_count)
    shrunk = existing_count > 0 and new_count < existing_count * MIN_SHRINK_RATIO
    if shrunk and not accept_shrink:
        raise GuardError(
            f"{new_count} endpoints would replace {existing_count} records in Drata "
            f"(under {MIN_SHRINK_RATIO:.0%}); rerun with --accept-shrink if that is expected"
        )


def _check_posture_coverage(payloads: list[Payload], config: TaniumConfig) -> None:
    empty = empty_posture_fields(payloads, config)
    if empty:
        raise GuardError(
            f"no data for {', '.join(empty)} on all {len(payloads)} endpoints. A sensor name "
            "may be "
            "wrong, unlicensed or not registered in Tanium Data Service; isEncrypted, primaryUser "
            "or sentinel may not be supplied by this tenant (see TANIUM_SKIP_FIELDS). If that is "
            "expected, list the field in TANIUM_ALLOW_EMPTY_FIELDS"
        )


def _cancel_stale_sessions(drata: DrataClient, resource_id: str) -> None:
    for session_id in drata.in_progress_session_ids(resource_id):
        if not session_id.startswith(SESSION_PREFIX):
            raise DrataError(
                f"session {session_id!r} was not started by this tool; resolve in Drata"
            )
        logger.warning("canceling stale session %s", session_id)
        drata.cancel_session(resource_id, session_id)


def _upload_and_complete(
    drata: DrataClient, resource_id: str, all_batches: list[list[Payload]], total: int
) -> str:
    session_id = new_session_id()
    completing = completed = False
    try:
        for batch in all_batches:
            drata.upload_batch(resource_id, session_id, batch)
        staged = drata.total_records(resource_id, session_id)
        if staged != total:
            raise GuardError(f"Drata staged {staged} records but {total} were sent")
        completing = True
        drata.complete_session(resource_id, session_id)
        completed = True
    finally:
        if not completed:
            _cancel_quietly(drata, resource_id, session_id, completing)
    return session_id


def _cancel_quietly(
    drata: DrataClient, resource_id: str, session_id: str, completion_attempted: bool
) -> None:
    try:
        drata.cancel_session(resource_id, session_id)
    except ConnectorError as exc:
        logger.error(
            "could not cancel session %s (maybe already completed), check Drata: %s",
            session_id,
            exc,
        )
    else:
        _log_canceled(session_id, completion_attempted)


def _log_canceled(session_id: str, completion_attempted: bool) -> None:
    if completion_attempted:
        logger.warning(
            "session %s canceled after a failed completion; Drata may already have applied it, "
            "check the data",
            session_id,
        )
    else:
        logger.warning("session %s canceled, live Drata data untouched", session_id)
