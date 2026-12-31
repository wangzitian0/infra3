"""The HTTP call that the operator scripts of the secrets stack share."""

from __future__ import annotations

import json
import urllib.error
import urllib.request


class CannotTell(Exception):
    """A step could not be read or did not do what it should."""


def call(method: str, url: str, headers: dict, body: dict | None = None) -> tuple[int, dict]:
    data = None if body is None else json.dumps(body).encode()
    headers = {"Content-Type": "application/json", **headers}
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as error:
        return error.code, {}
    except (OSError, ValueError) as error:
        raise CannotTell(f"{method} {url}: {type(error).__name__}") from None
