import logging
import random
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

import requests

from tanium_drata.errors import TransportError

logger = logging.getLogger(__name__)

MAX_BACKOFF_SECONDS = 60.0
MAX_CAUSE_CHARS = 200
TRANSIENT_ERRORS = (
    requests.ConnectionError,
    requests.Timeout,
    requests.exceptions.ChunkedEncodingError,
    requests.exceptions.ContentDecodingError,
)


@dataclass(frozen=True)
class RetryPolicy:
    retry_statuses: frozenset[int]
    max_attempts: int
    fixed_waits: Mapping[int, float] = field(default_factory=dict)
    skip_retry: Callable[[requests.Response], bool] | None = None


def send_with_retry(
    send: Callable[[], requests.Response], policy: RetryPolicy, label: str
) -> requests.Response:
    """Return the last response, retryable or not, so the caller reports one error shape."""
    for attempt in range(1, policy.max_attempts + 1):
        try:
            response = send()
        except requests.RequestException as exc:
            cause = _describe(exc)
            if not _is_transient(exc) or attempt == policy.max_attempts:
                raise TransportError(f"{label}: {cause} after {attempt} tries") from exc
            _wait(attempt, None, label, cause, policy)
            continue
        if _final(response, policy, attempt):
            return response
        _wait(attempt, response.status_code, label, f"HTTP {response.status_code}", policy)
    raise AssertionError("max_attempts must be at least 1")


def _final(response: requests.Response, policy: RetryPolicy, attempt: int) -> bool:
    if response.status_code not in policy.retry_statuses or attempt == policy.max_attempts:
        return True
    return policy.skip_retry is not None and policy.skip_retry(response)


def _wait(attempt: int, status: int | None, label: str, cause: str, policy: RetryPolicy) -> None:
    fixed = policy.fixed_waits.get(status) if status is not None else None
    delay = fixed if fixed is not None else _backoff(attempt)
    logger.warning("%s: %s, retrying in %.1fs (try %d)", label, cause, delay, attempt)
    time.sleep(delay)


def _backoff(attempt: int) -> float:
    return min(2.0**attempt, MAX_BACKOFF_SECONDS) + random.uniform(0.0, 1.0)


def _is_transient(exc: requests.RequestException) -> bool:
    return isinstance(exc, TRANSIENT_ERRORS) and not isinstance(exc, requests.exceptions.SSLError)


def _describe(exc: requests.RequestException) -> str:
    return f"{type(exc).__name__}: {str(exc)[:MAX_CAUSE_CHARS]}"
