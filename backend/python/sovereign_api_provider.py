"""SovereignAPIProvider: bounded client for the local DevAssist420 API.

No retries, external destinations, or implicit streaming. JWT forwarding is
optional for compatibility; the local API must independently verify it if
authentication is enabled.
"""
from __future__ import annotations

import json
import os
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class SovereignAPIProvider:
    def __init__(self, api_url=None, jwt_token=None, timeout=60):
        self.api_url = (
            api_url
            or os.environ.get("SOVEREIGN_API_URL")
            or "http://127.0.0.1:9897/api/v1"
        ).rstrip("/")
        self.jwt_token = jwt_token or os.environ.get("SOVEREIGN_API_JWT")
        if not isinstance(timeout, (int, float)) or not 1 <= timeout <= 60:
            raise ValueError("timeout must be between 1 and 60 seconds")
        self.timeout = float(timeout)
        parsed = urlsplit(self.api_url)
        if (
            parsed.scheme != "http"
            or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("SovereignAPIProvider accepts plain loopback HTTP endpoints only")

    @staticmethod
    def _extract_text(payload):
        choices = payload.get("choices") if isinstance(payload, dict) else None
        if isinstance(choices, list) and choices:
            content = choices[0].get("message", {}).get("content")
            if isinstance(content, str) and content.strip():
                return content
        if isinstance(payload, dict):
            for key in ("text", "response", "message"):
                value = payload.get(key)
                if isinstance(value, str) and value.strip():
                    return value
        raise RuntimeError("Unrecognized response format from Sovereign API")

    def _request(self, path, payload=None, timeout=None):
        headers = {"Accept": "application/json"}
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        if self.jwt_token:
            headers["Authorization"] = f"Bearer {self.jwt_token}"
        request = Request(f"{self.api_url}/{path.lstrip('/')}", data=data, headers=headers)
        try:
            opener = build_opener(_NoRedirect)
            with opener.open(request, timeout=self.timeout if timeout is None else timeout) as response:
                raw = response.read(1_048_577)
                if len(raw) > 1_048_576:
                    raise RuntimeError("Sovereign API response exceeded 1 MiB")
                return json.loads(raw.decode("utf-8"))
        except HTTPError as exc:
            raise RuntimeError(f"Sovereign API returned HTTP {exc.code}") from exc
        except URLError as exc:
            raise RuntimeError(f"Sovereign API is unavailable: {exc.reason}") from exc
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError("Sovereign API returned invalid JSON") from exc

    def chat(self, messages, context=None, max_tokens=1200, stream=False):
        if not isinstance(messages, list) or not messages or len(messages) > 32:
            raise ValueError("messages must contain between 1 and 32 entries")
        for entry in messages:
            if (
                not isinstance(entry, dict)
                or entry.get("role") not in {"system", "user", "assistant"}
                or not isinstance(entry.get("content"), str)
                or len(entry["content"]) > 10_000
            ):
                raise ValueError("messages contains an invalid entry")
        if not any(entry["role"] == "user" for entry in messages):
            raise ValueError("messages must contain a user entry")
        if not isinstance(max_tokens, int) or not 1 <= max_tokens <= 8192:
            raise ValueError("max_tokens must be between 1 and 8192")
        if stream:
            raise ValueError("streaming is not supported by this provider")
        if context is None:
            context = {}
        if not isinstance(context, dict):
            raise ValueError("context must be an object")
        if len(json.dumps(context, separators=(",", ":")).encode("utf-8")) > 65_536:
            raise ValueError("context must not exceed 64 KiB")

        payload = {
            "messages": messages,
            "max_tokens": max_tokens,
            "stream": False,
            "context": context,
        }
        return self._extract_text(self._request("/chat", payload))

    def health(self):
        try:
            self._request("/health", timeout=5)
            return True
        except RuntimeError:
            return False
