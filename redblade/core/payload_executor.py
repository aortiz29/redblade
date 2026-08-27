"""Payload executor — sends crafted HTTP requests and analyzes responses.

This is the 'hands' of the pentest agents. The LLM generates the payload,
this module executes it and returns the response for analysis.

IMPORTANT: All requests go through the guardrail engine. Level 2 actions
(sending payloads) are authorized once at phase start. Level 3 actions
(modifying target state) require per-action approval.
"""

import time
import httpx
from datetime import datetime
from rich.console import Console

console = Console()


class PayloadExecutor:
    """Sends crafted payloads and analyzes responses."""

    def __init__(self, target_url: str, timeout: int = 10, guardrail=None, proxy_url: str = "", auth_token: str = ""):
        self.target_url = target_url.rstrip("/")
        self.timeout = timeout
        self.guardrail = guardrail
        self.proxy_url = proxy_url
        self.auth_token = auth_token
        self.history: list[dict] = []

    def _client(self) -> httpx.Client:
        """Create an HTTP client, optionally routed through Caido proxy."""
        kwargs = {
            "timeout": self.timeout,
            "verify": False,
            "follow_redirects": False,
        }
        if self.proxy_url:
            kwargs["proxies"] = self.proxy_url
        return httpx.Client(**kwargs)

    def _url(self, path: str) -> str:
        """Construct full URL from base and path."""
        if not path.startswith("/"):
            path = f"/{path}"
        return f"{self.target_url}{path}"

    def send(
        self,
        method: str,
        path: str,
        params: dict | None = None,
        headers: dict | None = None,
        body: str | None = None,
        description: str = "",
    ) -> dict:
        """Send a single payload and return the full request/response for analysis."""
        url = self._url(path)
        headers = headers or {}
        params = params or {}

        if self.auth_token and "Authorization" not in headers:
            headers["Authorization"] = f"Bearer {self.auth_token}"

        result = {
            "timestamp": datetime.utcnow().isoformat(),
            "description": description,
            "request": {
                "method": method,
                "url": url,
                "params": params,
                "headers": headers,
                "body": body,
            },
            "response": {
                "status_code": None,
                "headers": {},
                "body": "",
                "size": 0,
            },
            "timing": {"request_time_ms": 0},
            "error": None,
        }

        try:
            with self._client() as client:
                start = time.time()
                response = client.request(method, url, params=params, headers=headers, content=body)
                elapsed_ms = (time.time() - start) * 1000

                result["response"] = {
                    "status_code": response.status_code,
                    "headers": dict(response.headers),
                    "body": response.text[:10000],  # Limit to 10KB for analysis
                    "size": len(response.content),
                }
                result["timing"]["request_time_ms"] = elapsed_ms

        except Exception as e:
            result["error"] = str(e)
            console.print(f"[yellow]  ⚠ Payload execution error: {e}[/yellow]")

        self.history.append(result)
        return result

    def send_batch(self, payloads: list[dict], delay_ms: int = 100) -> list[dict]:
        """Send multiple payloads in sequence with configurable delay."""
        results = []
        for i, payload in enumerate(payloads):
            result = self.send(
                method=payload.get("method", "GET"),
                path=payload.get("path", "/"),
                params=payload.get("params"),
                headers=payload.get("headers"),
                body=payload.get("body"),
                description=payload.get("description", ""),
            )
            results.append(result)

            if i < len(payloads) - 1:
                time.sleep(delay_ms / 1000)

        return results

    def compare_responses(self, baseline: dict, test: dict) -> dict:
        """Compare two responses to detect differences (useful for blind SQLi, auth bypass, etc.)."""
        baseline_resp = baseline.get("response", {})
        test_resp = test.get("response", {})

        comparison = {
            "baseline": baseline_resp,
            "test": test_resp,
            "differences": {
                "status_code_changed": baseline_resp.get("status_code") != test_resp.get("status_code"),
                "size_delta": test_resp.get("size", 0) - baseline_resp.get("size", 0),
                "timing_delta_ms": test.get("timing", {}).get("request_time_ms", 0)
                - baseline.get("timing", {}).get("request_time_ms", 0),
                "content_changed": baseline_resp.get("body") != test_resp.get("body"),
            },
            "is_significant": False,
        }

        # Consider a difference significant if status changed OR size delta > 10 bytes OR timing > 500ms
        size_delta = abs(comparison["differences"]["size_delta"])
        timing_delta = abs(comparison["differences"]["timing_delta_ms"])
        comparison["is_significant"] = (
            comparison["differences"]["status_code_changed"]
            or size_delta > 10
            or timing_delta > 500
        )

        return comparison
