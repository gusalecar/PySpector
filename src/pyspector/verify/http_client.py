"""Minimal stdlib HTTP client for the verifier (no third-party dependency).

Keeps the verifier importable in a bare environment; the online controller adds
no runtime requirement beyond CPython.
"""
from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from .plan import Request


@dataclass
class HttpResponse:
    status: int
    text: str
    error: str = ""


def send(req: Request, base_url: str, timeout: float = 10.0, max_bytes: int = 262_144) -> HttpResponse:
    url = base_url.rstrip("/") + req.path
    if req.query:
        url += "?" + urllib.parse.urlencode(req.query)

    data = None
    headers = dict(req.headers)
    if req.raw_body is not None:
        data = req.raw_body
        headers.setdefault("Content-Type", req.raw_content_type)
    elif req.json_body is not None:
        import json

        data = json.dumps(req.json_body).encode()
        headers.setdefault("Content-Type", "application/json")
    elif req.form is not None:
        data = urllib.parse.urlencode(req.form).encode()
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")

    request = urllib.request.Request(url, data=data, method=req.method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            body = resp.read(max_bytes)
            return HttpResponse(status=resp.status, text=body.decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        # A 500 is interesting — a payload may have crashed the sink and still
        # leaked the oracle signal in the error page.
        body = b""
        try:
            body = e.read(max_bytes)
        except Exception:
            pass
        return HttpResponse(status=e.code, text=body.decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return HttpResponse(status=0, text="", error=str(e))
