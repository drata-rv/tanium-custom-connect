import logging
from pathlib import Path
from typing import Any

from tanium_drata.config import DrataConfig, DrataTarget, TaniumConfig
from tanium_drata.drata import SESSION_PREFIX, DrataClient, new_session_id, resource_schema
from tanium_drata.errors import ConnectorError, DrataError, GuardError, SchemaMismatchError
from tanium_drata.mapping import map_endpoints
from tanium_drata.payload import (
    Payload,
    assert_unique_ids,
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
    return [record.to_payload() for record in map_endpoints(nodes, config.sensors)]


def run_dry_run(config: TaniumConfig, schema_path: Path) -> list[list[Payload]]:
    payloads = collect_payloads(config)
    validate_payloads(payloads, load_schema(schema_path))
    assert_unique_ids(payloads)
    return list(batches(payloads))


def describe_connection(config: DrataConfig) -> dict[str, Any]:
    connection = DrataClient(config).get_connection()
    resources = [
        {
            "id": resource.get("id"),
            "name": resource.get("name"),
            "schemaSha256": schema_hash(resource["schema"]) if resource.get("schema") else None,
        }
        for resource in connection.get("customResources", [])
    ]
    return {
        "connectionId": connection.get("id"),
        "name": connection.get("clientAlias"),
        "providerTypes": connection.get("providerTypes"),
        "resources": resources,
    }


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
    assert_unique_ids(payloads)
    existing = drata.total_records(target.resource_id)
    _check_wipe_guard(len(payloads), existing, accept_shrink)
    _cancel_stale_sessions(drata, target.resource_id)
    session_id = _upload_and_complete(drata, target.resource_id, payloads)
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


def _check_wipe_guard(new_count: int, existing_count: int, accept_shrink: bool) -> None:
    if new_count == 0:
        raise GuardError("Tanium returned no endpoints; refusing to replace Drata data with none")
    shrunk = existing_count > 0 and new_count < existing_count * MIN_SHRINK_RATIO
    if shrunk and not accept_shrink:
        raise GuardError(
            f"{new_count} endpoints would replace {existing_count} records in Drata "
            f"(under {MIN_SHRINK_RATIO:.0%}); rerun with --accept-shrink if that is expected"
        )


def _cancel_stale_sessions(drata: DrataClient, resource_id: str) -> None:
    for session_id in drata.in_progress_session_ids(resource_id):
        if not session_id.startswith(SESSION_PREFIX):
            raise DrataError(
                f"session {session_id!r} was not started by this tool; resolve in Drata"
            )
        logger.warning("canceling stale session %s", session_id)
        drata.cancel_session(resource_id, session_id)


def _upload_and_complete(drata: DrataClient, resource_id: str, payloads: list[Payload]) -> str:
    session_id = new_session_id()
    completed = False
    try:
        for batch in batches(payloads):
            drata.upload_batch(resource_id, session_id, batch)
        staged = drata.total_records(resource_id, session_id)
        if staged != len(payloads):
            raise GuardError(f"Drata staged {staged} records but {len(payloads)} were sent")
        drata.complete_session(resource_id, session_id)
        completed = True
    finally:
        if not completed:
            _cancel_quietly(drata, resource_id, session_id)
    return session_id


def _cancel_quietly(drata: DrataClient, resource_id: str, session_id: str) -> None:
    try:
        drata.cancel_session(resource_id, session_id)
    except ConnectorError as exc:
        logger.error("could not cancel session %s, check it in Drata: %s", session_id, exc)
    else:
        logger.warning("session %s canceled, live Drata data untouched", session_id)
