import logging
from collections.abc import Callable
from typing import Any, TypeVar

import requests

from tanium_drata.config import TaniumConfig
from tanium_drata.errors import TaniumError
from tanium_drata.queries import PassSpec, base_pass
from tanium_drata.retry import RetryPolicy, send_with_retry

logger = logging.getLogger(__name__)

GATEWAY_PATH = "/plugin/products/gateway/graphql"
SESSION_HEADER = "session"
REQUEST_TIMEOUT = (10, 120)
BODY_PREVIEW_CHARS = 300

T = TypeVar("T")

# Cursors expire five minutes after last use, so three tries with a 60s wait stay inside that.
RETRY_POLICY = RetryPolicy(
    retry_statuses=frozenset({408, 500, 502, 503, 504}),
    max_attempts=3,
    fixed_waits={503: 60.0},
    skip_retry=lambda response: "ResourceExhausted" in response.text,
)


class ResponseTooLargeError(TaniumError):
    pass


class TaniumClient:
    def __init__(self, config: TaniumConfig, session: requests.Session | None = None) -> None:
        self._config = config
        self._session = session or requests.Session()
        self._url = config.url + GATEWAY_PATH

    def query(self, text: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._post({"query": text, "variables": variables or {}})

    def sample_page(self, spec: PassSpec, size: int) -> list[dict[str, Any]]:
        page = self._fetch_page(spec, size, None)
        return [edge["node"] for edge in page["edges"]]

    def fetch_endpoint_nodes(self) -> list[dict[str, Any]]:
        return list(self.fetch_pass(base_pass(self._config), lambda node: node).values())

    def fetch_pass(
        self, spec: PassSpec, reduce: Callable[[dict[str, Any]], T | None]
    ) -> dict[str, T]:
        size = spec.page_size
        while True:
            try:
                return self._run_pass(spec, size, reduce)
            except ResponseTooLargeError as exc:
                if size == 1:
                    raise TaniumError(
                        f"{spec.name} pass: {exc}; retried down to page size 1"
                    ) from exc
                size = max(1, size // 2)
                logger.warning(
                    "%s pass: response too large, restarting at page size %d", spec.name, size
                )

    def _run_pass(
        self, spec: PassSpec, size: int, reduce: Callable[[dict[str, Any]], T | None]
    ) -> dict[str, T]:
        results: dict[str, T] = {}
        seen: set[str] = set()
        seen_cursors: set[str] = set()
        cursor: str | None = None
        received = 0
        while True:
            page = self._fetch_page(spec, size, cursor)
            received += len(page["edges"])
            for edge in page["edges"]:
                node = edge["node"]
                if str(node["id"]) in seen:
                    continue
                seen.add(str(node["id"]))
                reduced = reduce(node)
                if reduced is not None:
                    results[str(node["id"])] = reduced
            info = page["pageInfo"]
            if not info["hasNextPage"]:
                break
            cursor = info.get("endCursor")
            if not isinstance(cursor, str) or not cursor or cursor in seen_cursors:
                raise TaniumError(f"pagination did not advance past cursor {cursor!r}")
            seen_cursors.add(cursor)
        if received > len(seen):
            logger.warning("dropped %d duplicate endpoint rows from Tanium", received - len(seen))
        logger.info("%s pass: %d endpoints, %d with data", spec.name, len(seen), len(results))
        return results

    def _fetch_page(self, spec: PassSpec, size: int, cursor: str | None) -> dict[str, Any]:
        variables = {"first": size, "after": cursor}
        body = self._post({"query": spec.query, "variables": variables})
        page = _endpoints_page(body, spec)
        logger.debug("%s pass: page of %d endpoints", spec.name, len(page["edges"]))
        return page

    def _post(self, payload: dict[str, Any]) -> dict[str, Any]:
        headers = {SESSION_HEADER: self._config.api_token, "Content-Type": "application/json"}

        def send() -> requests.Response:
            return self._session.post(
                self._url, json=payload, headers=headers, timeout=REQUEST_TIMEOUT
            )

        response = send_with_retry(send, RETRY_POLICY, "Tanium Gateway")
        return _decode(response)


def _decode(response: requests.Response) -> dict[str, Any]:
    if response.status_code == 401:
        raise TaniumError(
            "Tanium rejected the API token (HTTP 401); "
            "check the token, its expiry and its trusted IP addresses"
        )
    if response.status_code == 403:
        raise TaniumError(
            "Tanium denied access (HTTP 403); the token's persona needs the Gateway User role "
            "and Token - Use, and the request must come from a trusted IP address"
        )
    if response.status_code != 200:
        preview = response.text[:BODY_PREVIEW_CHARS]
        status = response.status_code
        if "ResourceExhausted" in response.text:
            raise ResponseTooLargeError(f"Tanium Gateway returned HTTP {status}: {preview}")
        hint = " (very large responses can cause this: try a lower page size)"
        raise TaniumError(
            f"Tanium Gateway returned HTTP {status}{hint if status == 500 else ''}: {preview}"
        )
    try:
        body = response.json()
    except ValueError as exc:
        raise TaniumError(
            "Tanium Gateway returned a body that is not JSON; check TANIUM_URL "
            "(Tanium Cloud API hosts end in -api.cloud.tanium.com, not the console host)"
        ) from exc
    if not isinstance(body, dict):
        raise TaniumError("Tanium Gateway returned JSON that is not an object")
    return body


def _endpoints_page(body: dict[str, Any], spec: PassSpec) -> dict[str, Any]:
    raw_errors = body.get("errors")
    errors = [error for error in raw_errors if isinstance(error, dict)] if raw_errors else []
    data = body.get("data")
    page = data.get("endpoints") if isinstance(data, dict) else None
    if page is None:
        message = _failure_message(errors, spec)
        error_type = ResponseTooLargeError if "ResourceExhausted" in message else TaniumError
        raise error_type(message)
    for error in errors:
        logger.warning(
            "Tanium partial error: %s (path %s)", error.get("message"), error.get("path")
        )
    _require_page_shape(page)
    endpoints_page: dict[str, Any] = page
    return endpoints_page


def _require_page_shape(page: Any) -> None:
    edges = page.get("edges") if isinstance(page, dict) else None
    info = page.get("pageInfo") if isinstance(page, dict) else None
    if (
        not isinstance(edges, list)
        or not isinstance(info, dict)
        or not isinstance(info.get("hasNextPage"), bool)
    ):
        raise TaniumError("Tanium response lacks endpoints.edges or pageInfo.hasNextPage")
    for edge in edges:
        node = edge.get("node") if isinstance(edge, dict) else None
        if not isinstance(node, dict) or "id" not in node:
            raise TaniumError("Tanium returned an edge without a node id")


def _failure_message(errors: list[dict[str, Any]], spec: PassSpec) -> str:
    messages = "; ".join(str(error.get("message")) for error in errors) or "no data returned"
    hints = []
    rejected = _rejected_sensors(errors, list(spec.sensors))
    if rejected:
        hints.append(
            f"sensor(s) {rejected} rejected: check the TANIUM_SENSOR_* names on this tenant"
        )
    if "Cannot query field" in messages:
        hints.append(f"a queried field is not exposed: {spec.field_hint or 'check the module'}")
    if "ResourceExhausted" in messages:
        hints.append("response too large: lower the page size for this pass")
    return f"Tanium query failed: {messages}" + "".join(f" ({hint})" for hint in hints)


def _rejected_sensors(errors: list[dict[str, Any]], sensor_names: list[str]) -> list[str]:
    rejected = []
    for error in errors:
        extensions = error.get("extensions")
        argument_errors = extensions.get("argumentErrors") if isinstance(extensions, dict) else None
        for argument_error in argument_errors if isinstance(argument_errors, list) else []:
            index = _sensor_index(argument_error)
            if index is not None and index < len(sensor_names):
                rejected.append(sensor_names[index])
    return rejected


def _sensor_index(argument_error: Any) -> int | None:
    path = argument_error.get("path") if isinstance(argument_error, dict) else None
    if isinstance(path, list) and len(path) > 1 and path[0] == "sensors":
        return path[1] if isinstance(path[1], int) else None
    return None
