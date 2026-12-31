"""The HTTP call that the operator scripts of the secrets stack share."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request


class CannotTell(Exception):
    """A step could not be read or did not do what it should."""


def call(method: str, url: str, headers: dict, body: dict | None = None) -> tuple[int, dict]:
    data = None if body is None else json.dumps(body).encode()
    req_headers = {"Content-Type": "application/json", "User-Agent": "infra3-bao/1", **headers}
    cf_id, cf_secret = os.environ.get("CF_ACCESS_CLIENT_ID"), os.environ.get(
        "CF_ACCESS_CLIENT_SECRET"
    )
    if cf_id and cf_secret:
        req_headers.setdefault("CF-Access-Client-Id", cf_id)
        req_headers.setdefault("CF-Access-Client-Secret", cf_secret)
    request = urllib.request.Request(url, data=data, method=method, headers=req_headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as error:
        return error.code, {}
    except (OSError, ValueError) as error:
        raise CannotTell(f"{method} {url}: {type(error).__name__}") from None
