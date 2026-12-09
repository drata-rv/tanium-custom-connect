import logging
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import requests

from tanium_drata.config import DrataConfig
from tanium_drata.errors import DrataError
from tanium_drata.payload import Payload, to_json
from tanium_drata.retry import RetryPolicy, send_with_retry

logger = logging.getLogger(__name__)

API_PREFIX = "/public/v2"
SESSION_PREFIX = "sync-"
REQUEST_TIMEOUT = (10, 300)
BODY_PREVIEW_CHARS = 300
LIST_PAGE_SIZE = 500
MIN_REQUEST_INTERVAL = 60.0 / 500

# 409 is the documented "still completing" lock; the rest are transient.
RETRY_POLICY = RetryPolicy(retry_statuses=frozenset({409, 429, 500, 502, 503, 504}), max_attempts=6)

STATUS_HINTS = {
    400: "request rejected: check the session id, payload and resource",
    401: "API key rejected",
    402: "plan does not include Custom Connections",
    403: "API key lacks a required permission: see the README API key step",
    404: "connection, resource or session not found",
    409: "session still completing or in conflict: check the data in Drata before rerunning",
    412: "terms of service not accepted in Drata",
    413: "request body over the size limit",
    422: "request refused by Drata",
}


def new_session_id(now: datetime | None = None) -> str:
    moment = now or datetime.now(UTC)
    return SESSION_PREFIX + moment.strftime("%Y%m%dT%H%M%S")


def custom_resources(connection: Mapping[str, Any]) -> list[dict[str, Any]]:
    resources = connection.get("customResources")
    if not isinstance(resources, list) or not all(isinstance(item, dict) for item in resources):
        raise DrataError("connection response has no customResources list; check the API key")
    return resources


def resource_schema(connection: Mapping[str, Any], resource_id: str) -> dict[str, Any]:
    provider_types = connection.get("providerTypes")
    if not isinstance(provider_types, list) or "CUSTOM" not in provider_types:
        raise DrataError("connection is not a CUSTOM connection; check DRATA_CONNECTION_ID")
    for resource in custom_resources(connection):
        if str(resource.get("id")) == resource_id:
            schema = resource.get("schema")
            if not isinstance(schema, dict):
                raise DrataError(f"resource {resource_id} has no schema; redo the UI setup")
            return schema
    raise DrataError(f"resource {resource_id} not found on the connection; check DRATA_RESOURCE_ID")


class DrataClient:
    def __init__(self, config: DrataConfig, session: requests.Session | None = None) -> None:
        self._base = config.base_url + API_PREFIX
        self._connection_path = f"/custom-connections/{config.connection_id}"
        self._session = session or requests.Session()
        self._session.headers["Authorization"] = f"Bearer {config.api_key}"
        self._last_request = 0.0

    def get_connection(self) -> dict[str, Any]:
        body = self._request("GET", self._connection_path, params={"expand[]": "customResources"})
        if not isinstance(body, dict):
            raise DrataError("connection response is not an object")
        return body

    def total_records(self, resource_id: str, session_id: str | None = None) -> int:
        params = {"size": "1", "includeTotalCount": "true"}
        if session_id:
            params["sessionId"] = session_id
        body = self._request("GET", self._records_path(resource_id), params=params)
        return _total_count(body)

    def in_progress_session_ids(self, resource_id: str) -> list[str]:
        params = {"status": "IN_PROGRESS", "size": str(LIST_PAGE_SIZE)}
        body = self._request("GET", self._sessions_path(resource_id), params=params)
        items = _list_items(body)
        if not all(
            isinstance(item, dict) and isinstance(item.get("sessionId"), str) for item in items
        ):
            raise DrataError("sessions list items have no sessionId text (got a different shape)")
        return [item["sessionId"] for item in items]

    def upload_batch(self, resource_id: str, session_id: str, batch: list[Payload]) -> None:
        path = f"{self._sessions_path(resource_id)}/{session_id}"
        body = self._request("POST", path, body={"data": batch})
        _require_all_stored(body, batch)

    def complete_session(self, resource_id: str, session_id: str) -> None:
        body = self._session_action(resource_id, session_id, "complete")
        status = body.get("status") if isinstance(body, dict) else None
        if status is not None and status != "ACTIVE":
            raise DrataError(f"session {session_id} completion returned status {status!r}")

    def cancel_session(self, resource_id: str, session_id: str) -> None:
        self._session_action(resource_id, session_id, "cancel")

    def _session_action(self, resource_id: str, session_id: str, action: str) -> Any:
        path = f"{self._sessions_path(resource_id)}/{session_id}/actions"
        return self._request("POST", path, body={"action": action}, lenient_body=True)

    def _records_path(self, resource_id: str) -> str:
        return f"{self._connection_path}/resources/{resource_id}/records"

    def _sessions_path(self, resource_id: str) -> str:
        return f"{self._connection_path}/resources/{resource_id}/sessions"

    def _request(
        self,
        method: str,
        path: str,
        params: Mapping[str, str] | None = None,
        body: Mapping[str, Any] | None = None,
        lenient_body: bool = False,
    ) -> Any:
        data = to_json(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}

        def send() -> requests.Response:
            self._pace()
            return self._session.request(
                method,
                self._base + path,
                params=params,
                data=data,
                headers=headers,
                timeout=REQUEST_TIMEOUT,
            )

        response = send_with_retry(send, RETRY_POLICY, f"Drata {method} {path}")
        return _decode(response, method, path, lenient_body)

    def _pace(self) -> None:
        wait = MIN_REQUEST_INTERVAL - (time.monotonic() - self._last_request)
        if wait > 0:
            time.sleep(wait)
        self._last_request = time.monotonic()


def _decode(response: requests.Response, method: str, path: str, lenient_body: bool) -> Any:
    status = response.status_code
    logger.debug("%s %s -> HTTP %d", method, path, status)
    if status >= 400:
        hint = STATUS_HINTS.get(status, "unexpected error")
        raise DrataError(f"{method} {path} -> HTTP {status} ({hint}): {_error_text(response)}")
    if status == 204 or not response.content:
        return None
    try:
        return response.json()
    except ValueError as exc:
        if lenient_body:
            return None
        raise DrataError(f"{method} {path} -> HTTP {status} with a body that is not JSON") from exc


def _error_text(response: requests.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return response.text[:BODY_PREVIEW_CHARS]
    if isinstance(body, dict) and "message" in body:
        return str(body["message"])[:BODY_PREVIEW_CHARS]
    return response.text[:BODY_PREVIEW_CHARS]


def _require_all_stored(body: Any, batch: list[Payload]) -> None:
    if not isinstance(body, list) and not (isinstance(body, dict) and "error" in body):
        raise DrataError(f"batch response is not one result per record (got {_shape(body)})")
    items = body if isinstance(body, list) else [body]
    rejected = [item for item in items if not _is_stored(item)]
    for item in rejected:
        logger.error("Drata rejected record %s: %s", _record_id(item), _error_message(item))
    if rejected:
        raise DrataError(f"Drata rejected {len(rejected)} of {len(batch)} records in a batch")
    if sorted(str(item["id"]) for item in items) != sorted(str(record["id"]) for record in batch):
        raise DrataError("Drata acknowledged different record ids than the batch sent")


def _is_stored(item: Any) -> bool:
    if not isinstance(item, dict) or "id" not in item or "error" in item:
        return False
    status = item.get("statusCode")
    if status is None:
        return True
    return isinstance(status, int) and not isinstance(status, bool) and status < 400


def _record_id(item: Any) -> str:
    if not isinstance(item, dict):
        return "<unknown>"
    submitted = item.get("data")
    nested_id = submitted.get("id") if isinstance(submitted, dict) else None
    return str(item.get("id") or nested_id or "<unknown>")


def _error_message(item: Any) -> str:
    error = item.get("error") if isinstance(item, dict) else None
    if isinstance(error, dict):
        return str(error.get("message", error))
    return str(error or item)[:BODY_PREVIEW_CHARS]


def _total_count(body: Any) -> int:
    count = body.get("totalCount") if isinstance(body, dict) else None
    if isinstance(count, bool) or not isinstance(count, int):
        raise DrataError(f"list response has no integer totalCount (got {_shape(body)})")
    return count


def _list_items(body: Any) -> list[dict[str, Any]]:
    items = body.get("data") if isinstance(body, dict) else None
    if not isinstance(items, list):
        raise DrataError(f"list response has no data array (got {_shape(body)})")
    return items


def _shape(body: Any) -> str:
    return f"keys {sorted(body)}" if isinstance(body, dict) else type(body).__name__
