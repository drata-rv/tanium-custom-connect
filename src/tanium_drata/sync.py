import logging
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, TypeVar

from tanium_drata.config import (
    MODULE_GUARDED_FIELDS,
    OPTIONAL_FIELD_GROUPS,
    ZERO_IS_EMPTY_FIELDS,
    DrataConfig,
    DrataTarget,
    TaniumConfig,
)
from tanium_drata.drata import (
    SESSION_PREFIX,
    DrataClient,
    custom_resources,
    new_session_id,
    resource_schema,
)
from tanium_drata.errors import ConnectorError, DrataError, GuardError, SchemaMismatchError
from tanium_drata.mapping import Enrichment, map_endpoints
from tanium_drata.models import CountEntry
from tanium_drata.payload import (
    Payload,
    batches,
    load_schema,
    schema_hash,
    to_json,
    validate_payloads,
)
from tanium_drata.queries import PassSpec, findings_pass, software_pass
from tanium_drata.reducers import SEVERITIES, reduce_findings, reduce_software
from tanium_drata.tanium import TaniumClient

logger = logging.getLogger(__name__)

T = TypeVar("T")

MIN_SHRINK_RATIO = 0.90


def collect_payloads(config: TaniumConfig) -> list[Payload]:
    client = TaniumClient(config)
    nodes = client.fetch_endpoint_nodes()
    enrichment = _collect_enrichment(client, config, {str(node["id"]) for node in nodes})
    records = map_endpoints(nodes, config.sensors, config.skip_fields, enrichment)
    payloads = [record.to_payload() for record in records]
    _log_record_sizes(payloads)
    return payloads


def _collect_enrichment(
    client: TaniumClient, config: TaniumConfig, population: set[str]
) -> Enrichment:
    software = comply = vulnerabilities = None
    if "software" in config.modules:
        software = _extra_pass(
            client,
            software_pass(config),
            lambda node: reduce_software(node, config.software_groups),
            population,
        )
    if config.modules & {"comply", "vulnerabilities"}:
        findings = _extra_pass(
            client,
            findings_pass(config),
            lambda node: reduce_findings(node, config.findings, config.modules, config.rule_groups),
            population,
        )
        if "comply" in config.modules:
            comply = {i: f.comply for i, f in findings.items() if f.comply is not None}
        if "vulnerabilities" in config.modules:
            vulnerabilities = {
                i: f.vulnerabilities for i, f in findings.items() if f.vulnerabilities is not None
            }
    enrichment = Enrichment(config.modules, software, comply, vulnerabilities)
    _warn_about_vocabulary(enrichment, config)
    return enrichment


def _warn_about_vocabulary(enrichment: Enrichment, config: TaniumConfig) -> None:
    states = _seen(c.comply_state_counts for c in (enrichment.comply or {}).values())
    if states and config.findings.fail_state.strip().casefold() not in {
        (value or "").strip().casefold() for value in states
    }:
        logger.warning(
            "no finding has state %r (TANIUM_COMPLY_FAIL_STATE); states seen: %s",
            config.findings.fail_state,
            sorted(value or "<none>" for value in states),
        )
    severities = _seen(v.vuln_severity_counts for v in (enrichment.vulnerabilities or {}).values())
    unrecognized = sorted(
        value or "<none>"
        for value in severities
        if (value or "").strip().casefold() not in SEVERITIES
    )
    if unrecognized:
        logger.warning(
            "severities counted as other (vulnOtherCount): %s; the record keeps them in "
            "vulnSeverityCounts",
            unrecognized,
        )


def _seen(distributions: Iterable[list[CountEntry] | None]) -> set[str | None]:
    return {entry["value"] for counts in distributions for entry in counts or []}


def _extra_pass(
    client: TaniumClient,
    spec: PassSpec,
    reduce: Callable[[dict[str, Any]], T | None],
    population: set[str],
) -> dict[str, T]:
    results = client.fetch_pass(spec, reduce)
    unknown = set(results) - population
    if unknown:
        logger.warning(
            "%s pass: %d endpoints are not in the base pass and were ignored",
            spec.name,
            len(unknown),
        )
    return {node_id: value for node_id, value in results.items() if node_id in population}


def _log_record_sizes(payloads: list[Payload]) -> None:
    sizes = sorted(len(to_json(payload).encode()) for payload in payloads)
    if sizes:
        logger.info(
            "record size bytes: median %d, max %d, total %d",
            sizes[len(sizes) // 2],
            sizes[-1],
            sum(sizes),
        )


def empty_posture_fields(payloads: list[Payload], config: TaniumConfig) -> list[str]:
    guarded = [name for name, sensor in config.sensors.by_field().items() if sensor]
    guarded += sorted(OPTIONAL_FIELD_GROUPS - config.skip_fields)
    guarded += [name for module in sorted(config.modules) for name in MODULE_GUARDED_FIELDS[module]]
    return [
        field_name
        for field_name in guarded
        if field_name not in config.allow_empty_fields
        and all(_has_no_data(payload[field_name], field_name) for payload in payloads)
    ]


def _has_no_data(value: Any, field_name: str) -> bool:
    if isinstance(value, dict):
        return all(_has_no_data(item, field_name) for item in value.values())
    return value is None or (field_name in ZERO_IS_EMPTY_FIELDS and value == 0)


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
