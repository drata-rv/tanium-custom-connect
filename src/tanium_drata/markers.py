NO_RESULTS_MARKER = "[no results]"
SENSOR_ERROR_PREFIX = "TSE-Error"


def is_unavailable(text: str) -> bool:
    return text == NO_RESULTS_MARKER or text.startswith(SENSOR_ERROR_PREFIX)


def usable_text(text: str) -> str | None:
    return None if is_unavailable(text) else text
