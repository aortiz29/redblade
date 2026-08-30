"""API enumeration engine — discovers and maps API endpoints live.

Performs:
1. Base path discovery (/api/, /api/v1/, /rest/, etc.)
2. Endpoint fuzzing with wordlists
3. HTTP method enumeration per endpoint (GET/POST/PUT/DELETE/PATCH/OPTIONS)
4. Authentication testing per endpoint (no auth, invalid auth, valid auth)
5. Parameter discovery
6. OpenAPI/Swagger spec comparison (if available)
7. CORS testing per endpoint

Every method here makes real HTTP requests and returns raw, structured data —
no LLM involved. The phase that owns this module decides what to do with the
results (Phase 05 hands them to an LLM agent for judgment).
"""

import hashlib
import time
import uuid
import httpx
from rich.console import Console

console = Console()

BASE_PATH_PREFIXES = [
    "/api", "/api/v1", "/api/v2", "/api/v3", "/v1", "/v2", "/rest", "/graphql", "/ws",
]

COMMON_API_PATHS = [
    "users", "admin", "config", "health", "metrics", "debug", "status", "info",
    "version", "ping", "login", "register", "logout", "reset", "verify",
    "upload", "download", "export", "import", "search", "filter", "webhook",
    "callback", "notify", "internal", "private", "public", "test", "dev",
    "staging", "v1", "v2", "v3", "api", "rest", "graphql", "ws",
]

FRAMEWORK_PATHS = ["actuator", "wp-json", "_next", "strapi", ".well-known"]

COMMON_EXTENSIONS = [".json", ".xml", ".yaml", ".csv", ".bak", ".old", ".orig"]

COMMON_PARAMETERS = [
    "id", "user_id", "token", "api_key", "debug", "verbose", "admin", "test",
    "format", "callback", "redirect", "url", "file", "path", "cmd", "query",
    "search", "sort", "order", "limit", "offset", "page",
]

# A representative value to send for each parameter when probing for acceptance
PARAM_PROBE_VALUES = {
    "id": "1", "user_id": "1", "token": "test", "api_key": "test",
    "debug": "true", "verbose": "1", "admin": "1", "test": "1",
    "format": "json", "callback": "test", "redirect": "https://example.com",
    "url": "https://example.com", "file": "test.txt", "path": "/etc/passwd",
    "cmd": "id", "query": "test", "search": "test", "sort": "id",
    "order": "asc", "limit": "1", "offset": "0", "page": "1",
}

DEFAULT_WORDLIST = COMMON_API_PATHS + FRAMEWORK_PATHS

HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"]


class ApiEnumerator:
    """Live API enumeration against a single target_url (a base URL, e.g. the
    site root or an already-known API base path)."""

    def __init__(self, target_url: str, timeout: int = 5, auth_token: str = ""):
        self.target_url = target_url
        self.timeout = timeout
        self.auth_token = auth_token
        self.results: dict = {}
        # Negative baseline captured by calibrate_baseline(): the response the
        # target gives for a path that CANNOT exist. Any later response identical
        # to this is a soft-404 / catch-all, not a real endpoint.
        self.baseline: dict | None = None

    def _client(self) -> httpx.Client:
        return httpx.Client(timeout=self.timeout, verify=False, follow_redirects=False)

    # ------------------------------------------------------------------
    @staticmethod
    def _fingerprint(response) -> dict:
        """Content-level fingerprint of a response — status, byte length, and a
        hash of the body. Two responses with the same fingerprint are, for our
        purposes, the same page (used for soft-404/catch-all detection)."""
        body = response.content or b""
        return {
            "status_code": response.status_code,
            "response_size": len(body),
            "content_hash": hashlib.sha256(body).hexdigest(),
            "content_type": response.headers.get("content-type", ""),
        }

    def _matches_baseline(self, fp: dict | None, method: str = "get") -> bool:
        """True if ``fp`` is identical (status + size + body hash) to the negative
        baseline for the given method. Falls back to the GET baseline if no
        method-specific baseline was captured."""
        if not fp or not self.baseline:
            return False
        base = self.baseline.get(method) or self.baseline.get("get")
        if not base:
            return False
        return (
            fp["status_code"] == base["status_code"]
            and fp["response_size"] == base["response_size"]
            and fp["content_hash"] == base["content_hash"]
        )

    # ------------------------------------------------------------------
    def calibrate_baseline(self) -> dict:
        """Probe a path that cannot exist and record the response as the negative
        baseline. A catch-all / default-vhost front controller answers arbitrary
        paths (and often arbitrary methods) with one uniform page; capturing that
        page here lets every later probe be compared against it, so we never
        report the catch-all as a real endpoint. Captures both a GET and a
        POST+JSON baseline, since catch-alls frequently answer every method
        identically."""
        console.print("[cyan]  Calibrating soft-404/catch-all baseline...[/cyan]")
        baseline: dict = {"get": None, "post": None, "probe_path": None}
        try:
            with self._client() as client:
                probe_path = f"/redblade-baseline-test-404-{uuid.uuid4().hex}"
                baseline["probe_path"] = probe_path
                try:
                    r = client.get(self._url(probe_path), headers=self._headers())
                    baseline["get"] = self._fingerprint(r)
                except Exception:
                    pass
                try:
                    r = client.post(
                        self._url(probe_path),
                        headers={**self._headers(), "Content-Type": "application/json"},
                        content="{}",
                    )
                    baseline["post"] = self._fingerprint(r)
                except Exception:
                    pass
        except Exception as e:
            console.print(f"[dim]  Baseline calibration error: {e}[/dim]")

        self.baseline = baseline
        g = baseline.get("get")
        if g:
            console.print(
                f"[green]  ✓ Baseline captured: non-existent path -> "
                f"{g['status_code']} / {g['response_size']}B "
                f"(hash {g['content_hash'][:12]}…)[/green]"
            )
        else:
            console.print("[yellow]  ⚠ Baseline calibration returned no GET response[/yellow]")
        return baseline

    def _url(self, path: str) -> str:
        base = self.target_url.rstrip("/")
        if not path.startswith("/"):
            path = f"/{path}"
        return f"{base}{path}"

    def _headers(self) -> dict:
        """Return headers with auth token if available."""
        if self.auth_token:
            return {"Authorization": f"Bearer {self.auth_token}"}
        return {}

    # ------------------------------------------------------------------
    def discover_base_paths(self) -> list[dict]:
        """Probe common API base-path prefixes; return the ones that don't 404."""
        console.print("[cyan]  Discovering API base paths...[/cyan]")
        found: list[dict] = []
        try:
            with self._client() as client:
                for prefix in BASE_PATH_PREFIXES:
                    try:
                        response = client.get(self._url(prefix), headers=self._headers())
                    except Exception:
                        continue
                    if response.status_code != 404:
                        fp = self._fingerprint(response)
                        found.append({
                            "path": prefix,
                            "status_code": response.status_code,
                            "content_type": response.headers.get("content-type", ""),
                            "matches_baseline": self._matches_baseline(fp, "get"),
                        })
        except Exception as e:
            console.print(f"[dim]  Base path discovery error: {e}[/dim]")

        console.print(f"[green]  ✓ {len(found)} base path(s) respond (non-404)[/green]")
        return found

    # ------------------------------------------------------------------
    def fuzz_endpoints(self, base_path: str, wordlist: list[str], timeout_sec: float = float('inf'), start_time: float | None = None) -> list[dict]:
        """Append each wordlist entry to base_path and check for a real response.

        Args:
            base_path: Base path to fuzz against (e.g., "/api")
            wordlist: List of words to fuzz
            timeout_sec: Total timeout in seconds for this fuzz operation
            start_time: Start time (for tracking global timeout across multiple calls)
        """
        found: list[dict] = []
        start_time = start_time or time.time()

        try:
            with self._client() as client:
                for idx, word in enumerate(wordlist, 1):
                    # Check global timeout
                    elapsed = time.time() - start_time
                    if elapsed > timeout_sec:
                        console.print(f"[yellow]  ⚠ Fuzzing timeout ({timeout_sec}s) reached after {idx-1}/{len(wordlist)} paths[/yellow]")
                        break

                    # Progress every 10 paths
                    if idx % 10 == 0:
                        console.print(f"[cyan]  Fuzzing: {idx}/{len(wordlist)} paths tested...[/cyan]")

                    path = f"{base_path.rstrip('/')}/{word.lstrip('/')}"
                    try:
                        response = client.get(self._url(path), headers=self._headers())
                    except Exception:
                        continue

                    if response.status_code == 404:
                        continue

                    # Calibrated catch-all detection: a response byte-identical to
                    # the negative baseline is the soft-404 page, not a real route.
                    fp = self._fingerprint(response)
                    if self._matches_baseline(fp, "get"):
                        continue

                    body_lower = response.text[:1000].lower()
                    if response.status_code == 200 and (
                        "not found" in body_lower or "404" in body_lower
                    ):
                        continue  # soft-404 / generic catch-all error page

                    found.append({
                        "path": path,
                        "status_code": response.status_code,
                        "content_type": response.headers.get("content-type", ""),
                        "response_size": len(response.content),
                        "content_hash": fp["content_hash"],
                    })
        except Exception as e:
            console.print(f"[dim]  Endpoint fuzzing error on {base_path}: {e}[/dim]")

        return found

    # ------------------------------------------------------------------
    def enumerate_methods(self, endpoint: str, timeout_sec: float = float('inf'), start_time: float | None = None) -> dict:
        """Probe every HTTP method against one endpoint; capture OPTIONS' Allow header.

        Args:
            endpoint: Endpoint path to test
            timeout_sec: Timeout in seconds from start_time
            start_time: Start time for timeout checking
        """
        start_time = start_time or time.time()
        result: dict = {"endpoint": endpoint, "methods": {}, "allowed_methods_header": None, "timed_out": False}
        try:
            with self._client() as client:
                for method in HTTP_METHODS:
                    # Check timeout
                    if time.time() - start_time > timeout_sec:
                        result["timed_out"] = True
                        break

                    try:
                        response = client.request(method, self._url(endpoint), headers=self._headers())
                        result["methods"][method] = response.status_code
                        if method == "OPTIONS":
                            allow = response.headers.get("allow")
                            if allow:
                                result["allowed_methods_header"] = allow
                    except Exception:
                        result["methods"][method] = None
        except Exception as e:
            console.print(f"[dim]  Method enumeration error on {endpoint}: {e}[/dim]")

        return result

    # ------------------------------------------------------------------
    def test_auth(self, endpoint: str, use_post: bool = False, timeout_sec: float = float('inf'), start_time: float | None = None) -> dict:
        """Compare no-auth, invalid-token, malformed-header, and (if available)
        valid-token responses to judge whether authentication is actually enforced.

        The comparison is done on the FULL response (status + body hash), not on
        the status code alone, and using the endpoint's real HTTP verb: when
        ``use_post`` is set (the endpoint is a POST-only handler, per
        ``requires_post``), every probe is a POST with a JSON body so the requests
        actually reach the handler instead of the catch-all. Authentication is
        judged ENFORCED when the valid-token response differs from the no-token
        response — the only reliable signal that the token changed anything.

        Args:
            endpoint: Endpoint path to test
            use_post: Send POST + JSON {} instead of GET (for POST-only endpoints)
            timeout_sec: Timeout in seconds from start_time
            start_time: Start time for timeout checking
        """
        start_time = start_time or time.time()
        method = "POST" if use_post else "GET"
        result: dict = {
            "endpoint": endpoint,
            "method": method,
            "no_auth": None,
            "invalid_auth": None,
            "invalid_format": None,
            "valid_auth": None,
            "no_auth_response": None,
            "valid_auth_response": None,
            "auth_enforced": None,
            "auth_differentiates": None,
            "matches_baseline": None,
            "timed_out": False,
        }

        def _request(client, auth_header: str | None):
            headers: dict = {}
            if auth_header is not None:
                headers["Authorization"] = auth_header
            if use_post:
                headers["Content-Type"] = "application/json"
                return client.post(self._url(endpoint), headers=headers, content="{}")
            return client.get(self._url(endpoint), headers=headers)

        try:
            with self._client() as client:
                if time.time() - start_time > timeout_sec:
                    result["timed_out"] = True
                    return result
                r = _request(client, None)
                no_auth_fp = self._fingerprint(r)
                result["no_auth"] = r.status_code
                result["no_auth_response"] = no_auth_fp

                if time.time() - start_time > timeout_sec:
                    result["timed_out"] = True
                    return result
                r = _request(client, "Bearer invalid_token")
                result["invalid_auth"] = r.status_code

                if time.time() - start_time > timeout_sec:
                    result["timed_out"] = True
                    return result
                r = _request(client, "invalid_token")
                result["invalid_format"] = r.status_code

                valid_auth_fp = None
                if self.auth_token:
                    if time.time() - start_time > timeout_sec:
                        result["timed_out"] = True
                        return result
                    r = _request(client, f"Bearer {self.auth_token}")
                    valid_auth_fp = self._fingerprint(r)
                    result["valid_auth"] = r.status_code
                    result["valid_auth_response"] = valid_auth_fp

            # Did every probe just hit the catch-all? Then auth is indeterminate.
            result["matches_baseline"] = self._matches_baseline(
                no_auth_fp, "post" if use_post else "get"
            )

            if result["matches_baseline"]:
                # Every probe (including the valid-token one) just hit the catch-all;
                # nothing reached a real handler, so auth is INDETERMINATE, not
                # "not enforced". Leaving this None keeps the phase from emitting a
                # false "no enforced authentication" finding for the soft-404 page.
                result["auth_differentiates"] = None
                result["auth_enforced"] = None
            elif valid_auth_fp is not None:
                # Real signal: does the valid token produce a DIFFERENT response
                # (status or body) than sending no token at all?
                differentiates = (
                    no_auth_fp["content_hash"] != valid_auth_fp["content_hash"]
                    or no_auth_fp["status_code"] != valid_auth_fp["status_code"]
                )
                result["auth_differentiates"] = differentiates
                result["auth_enforced"] = differentiates
            else:
                # No valid token supplied and the response is NOT the catch-all —
                # fall back to the status-code heuristic.
                no_auth_ok = result["no_auth"] is not None and result["no_auth"] < 400
                invalid_auth_ok = result["invalid_auth"] is not None and result["invalid_auth"] < 400
                result["auth_enforced"] = not (no_auth_ok or invalid_auth_ok)

        except Exception as e:
            console.print(f"[dim]  Auth testing error on {endpoint}: {e}[/dim]")

        return result

    # ------------------------------------------------------------------
    def test_auth_sampled(
        self,
        endpoint: str,
        use_post: bool = False,
        n_samples: int = 8,
        delay_ms: float = 200,
        timeout_sec: float = float('inf'),
        start_time: float | None = None,
    ) -> dict:
        """Test authentication with multiple interleaved samples.

        A single no-auth/valid-auth comparison is unreliable against APIs whose
        response body rotates on its own (e.g. a timestamp embedded in an
        otherwise-identical payload) — the bodies would differ regardless of
        auth state, producing a false "auth enforced" verdict. This samples
        each auth state N times, round-robin, and compares the resulting SETS
        of body hashes rather than a single pair:

        - valid_auth hash set == no_auth hash set -> token has no effect
        - valid_auth hash set disjoint from no_auth hash set -> auth changes response
        - partial overlap -> non-deterministic body; inconclusive without more
          samples or body normalization

        Args:
            endpoint: Endpoint path to test
            use_post: Send POST + JSON {} instead of GET (for POST-only endpoints)
            n_samples: number of samples PER auth state (total = n_samples × states)
            delay_ms: delay between requests in milliseconds
            timeout_sec: Timeout in seconds from start_time
            start_time: Start time for timeout checking
        """
        start_time = start_time or time.time()
        method = "POST" if use_post else "GET"

        configs = [
            {"name": "no_auth", "header": None},
            {"name": "invalid_auth", "header": "Bearer invalid_token_12345"},
        ]
        if self.auth_token:
            configs.append({"name": "valid_auth", "header": f"Bearer {self.auth_token}"})

        samples: dict = {c["name"]: [] for c in configs}
        total_requests = n_samples * len(configs)
        timed_out = False

        console.print(
            f"[dim]    Sampled auth test on {endpoint}: {n_samples} samples × "
            f"{len(configs)} states = {total_requests} requests[/dim]"
        )

        try:
            with self._client() as client:
                for i in range(n_samples):
                    for config in configs:
                        if time.time() - start_time > timeout_sec:
                            timed_out = True
                            break
                        headers: dict = {}
                        if config["header"] is not None:
                            headers["Authorization"] = config["header"]
                        try:
                            if use_post:
                                headers["Content-Type"] = "application/json"
                                r = client.post(self._url(endpoint), headers=headers, content="{}")
                            else:
                                r = client.get(self._url(endpoint), headers=headers)
                            fp = self._fingerprint(r)
                            samples[config["name"]].append({
                                "status": fp["status_code"],
                                "size": fp["response_size"],
                                "hash": fp["content_hash"][:12],
                                "sample_index": i,
                            })
                        except Exception:
                            samples[config["name"]].append({
                                "status": 0, "size": 0, "hash": "error", "sample_index": i,
                            })
                        time.sleep(delay_ms / 1000)
                    if timed_out:
                        break
        except Exception as e:
            console.print(f"[dim]  Sampled auth testing error on {endpoint}: {e}[/dim]")

        hash_sets = {
            name: set(s["hash"] for s in sample_list if s["hash"] != "error")
            for name, sample_list in samples.items()
        }
        status_sets = {
            name: set(s["status"] for s in sample_list if s["status"] != 0)
            for name, sample_list in samples.items()
        }

        result: dict = {
            "endpoint": endpoint,
            "method": method,
            "hash_sets": {k: sorted(v) for k, v in hash_sets.items()},
            "status_sets": {k: sorted(v) for k, v in status_sets.items()},
            "samples_per_state": n_samples,
            "total_requests": total_requests,
            "timed_out": timed_out,
        }

        no_auth_hashes = hash_sets.get("no_auth", set())
        valid_auth_hashes = hash_sets.get("valid_auth", set())
        no_auth_statuses = status_sets.get("no_auth", set())
        valid_auth_statuses = status_sets.get("valid_auth", set())

        if not valid_auth_hashes:
            result["auth_enforced"] = None
            result["confidence"] = "no_token"
            result["reasoning"] = "No valid auth token provided — cannot determine auth enforcement"
        elif valid_auth_statuses != no_auth_statuses:
            result["auth_enforced"] = True
            result["confidence"] = "high"
            result["reasoning"] = (
                f"Status codes differ: no_auth={sorted(no_auth_statuses)}, "
                f"valid_auth={sorted(valid_auth_statuses)}"
            )
        elif valid_auth_hashes == no_auth_hashes:
            result["auth_enforced"] = False
            result["confidence"] = "high"
            result["reasoning"] = "Hash sets identical — token has no observable effect"
        elif valid_auth_hashes.issubset(no_auth_hashes):
            result["auth_enforced"] = False
            result["confidence"] = "medium"
            result["reasoning"] = "Valid auth hashes are subset of no-auth hashes"
        elif valid_auth_hashes.isdisjoint(no_auth_hashes):
            result["auth_enforced"] = True
            result["confidence"] = "high"
            result["reasoning"] = "Hash sets completely disjoint — auth changes response"
        else:
            overlap = valid_auth_hashes & no_auth_hashes
            unique_to_auth = valid_auth_hashes - no_auth_hashes
            result["auth_enforced"] = None
            result["confidence"] = "low"
            result["reasoning"] = (
                f"Partial overlap: {len(overlap)} shared, {len(unique_to_auth)} unique to auth. "
                f"Non-deterministic response suspected — increase n_samples or normalize body."
            )

        return result

    # ------------------------------------------------------------------
    def discover_parameters(self, endpoint: str, timeout_sec: float = float('inf'), start_time: float | None = None) -> list[dict]:
        """Probe common parameters as query args; flag ones that measurably
        change the response compared to a parameter-free baseline request.

        Args:
            endpoint: Endpoint path to test
            timeout_sec: Timeout in seconds from start_time
            start_time: Start time for timeout checking
        """
        start_time = start_time or time.time()
        accepted: list[dict] = []
        try:
            with self._client() as client:
                # Check timeout before baseline
                if time.time() - start_time > timeout_sec:
                    return accepted

                baseline = client.get(self._url(endpoint), headers=self._headers())
                baseline_len = len(baseline.content)
                baseline_status = baseline.status_code

                for param in COMMON_PARAMETERS:
                    # Check timeout
                    if time.time() - start_time > timeout_sec:
                        break

                    value = PARAM_PROBE_VALUES.get(param, "1")
                    try:
                        response = client.get(self._url(endpoint), params={param: value}, headers=self._headers())
                    except Exception:
                        continue

                    size_delta = abs(len(response.content) - baseline_len)
                    changed = response.status_code != baseline_status or size_delta > 10
                    if changed:
                        accepted.append({
                            "parameter": param,
                            "value_tested": value,
                            "baseline_status": baseline_status,
                            "status_with_param": response.status_code,
                            "size_delta": size_delta,
                        })
        except Exception as e:
            console.print(f"[dim]  Parameter discovery error on {endpoint}: {e}[/dim]")

        return accepted

    # ------------------------------------------------------------------
    def test_cors(self, endpoint: str, timeout_sec: float = float('inf'), start_time: float | None = None) -> dict:
        """Send a malicious Origin and check whether it's reflected, and whether
        credentials/wildcard are allowed alongside it.

        Args:
            endpoint: Endpoint path to test
            timeout_sec: Timeout in seconds from start_time
            start_time: Start time for timeout checking
        """
        start_time = start_time or time.time()
        result: dict = {
            "endpoint": endpoint,
            "reflects_origin": False,
            "allows_credentials": False,
            "wildcard": False,
            "acao_value": None,
            "timed_out": False,
        }
        try:
            # Check timeout
            if time.time() - start_time > timeout_sec:
                result["timed_out"] = True
                return result

            with self._client() as client:
                headers = self._headers()
                headers["Origin"] = "https://evil.com"
                response = client.get(self._url(endpoint), headers=headers)
                acao = response.headers.get("access-control-allow-origin")
                acac = response.headers.get("access-control-allow-credentials")
                result["acao_value"] = acao
                if acao == "https://evil.com":
                    result["reflects_origin"] = True
                if acao == "*":
                    result["wildcard"] = True
                if acac and acac.strip().lower() == "true":
                    result["allows_credentials"] = True
        except Exception as e:
            console.print(f"[dim]  CORS testing error on {endpoint}: {e}[/dim]")

        return result

    # ------------------------------------------------------------------
    def compare_with_spec(self, endpoints: list, spec_url: str) -> list[dict]:
        """Download an OpenAPI/Swagger spec and diff it against discovered endpoints."""
        discovered_paths = {
            e.get("path") or e.get("endpoint") for e in endpoints if isinstance(e, dict)
        }
        discovered_paths.discard(None)

        documented_paths: set[str] = set()
        try:
            with self._client() as client:
                response = client.get(spec_url, headers=self._headers())
                if response.status_code == 200:
                    spec = response.json()
                    documented_paths = set(spec.get("paths", {}).keys())
        except Exception as e:
            console.print(f"[dim]  Spec comparison error: {e}[/dim]")
            return []

        comparison: list[dict] = []
        for path in discovered_paths:
            if not any(path.endswith(doc) or doc.endswith(path) for doc in documented_paths):
                comparison.append({
                    "path": path,
                    "status": "shadow_api",
                    "reason": "Discovered live but not present in the OpenAPI/Swagger spec.",
                })
        for doc in documented_paths:
            if not any(doc.endswith(p) or p.endswith(doc) for p in discovered_paths):
                comparison.append({
                    "path": doc,
                    "status": "documented_not_found",
                    "reason": "Present in the spec but did not respond during live enumeration.",
                })
        return comparison

    # ------------------------------------------------------------------
    def probe_known_endpoints(self, known_endpoints: list[str], timeout_sec: float = float('inf'), start_time: float | None = None) -> list[dict]:
        """Probe user-supplied known endpoints directly (a single GET each) and
        return them in the same dict shape fuzz_endpoints produces.

        Unlike fuzzing, these are treated as real endpoints regardless of the
        response: they are recorded even on 404/403/soft-404, since the caller
        asserted they exist. They are marked with ``source: "known"`` so the
        downstream phase/LLM can tell them apart from fuzz-discovered paths.

        Each known endpoint is probed with BOTH a GET and a POST+JSON empty body
        ({}), because many real API handlers (webhooks, RPC-style/value-transfer
        endpoints) only respond meaningfully to POST and return the catch-all page
        for GET. The result records whether each method matched the negative
        baseline, and sets:
          - ``is_catch_all``: both GET and POST matched the baseline (no real
            handler reached by either verb).
          - ``requires_post``: GET matched the baseline but POST returned a
            distinct response — a real POST-only endpoint. Phase 07 should send a
            JSON body to exercise it.
        """
        found: list[dict] = []
        start_time = start_time or time.time()
        console.print(f"[cyan]  Probing {len(known_endpoints)} user-supplied known endpoint(s)...[/cyan]")

        try:
            with self._client() as client:
                for raw in known_endpoints:
                    if time.time() - start_time > timeout_sec:
                        console.print(f"[yellow]  ⚠ Timeout while probing known endpoints[/yellow]")
                        break
                    path = raw.strip()
                    if not path:
                        continue
                    if not path.startswith("/"):
                        path = f"/{path}"

                    get_fp = None
                    post_fp = None
                    error = None
                    try:
                        gr = client.get(self._url(path), headers=self._headers())
                        get_fp = self._fingerprint(gr)
                    except Exception as e:
                        error = str(e)
                    try:
                        pr = client.post(
                            self._url(path),
                            headers={**self._headers(), "Content-Type": "application/json"},
                            content="{}",
                        )
                        post_fp = self._fingerprint(pr)
                    except Exception as e:
                        error = error or str(e)

                    get_is_baseline = self._matches_baseline(get_fp, "get")
                    post_is_baseline = self._matches_baseline(post_fp, "post")
                    # POST reached a real handler if it returned something distinct
                    # from BOTH the baseline and the (catch-all) GET response.
                    post_differs = bool(
                        post_fp
                        and not post_is_baseline
                        and (get_fp is None or post_fp["content_hash"] != get_fp["content_hash"])
                    )
                    requires_post = bool(get_is_baseline and post_differs)
                    is_catch_all = bool(
                        get_fp is not None
                        and get_is_baseline
                        and (post_fp is None or post_is_baseline)
                    )

                    rec = {
                        "path": path,
                        "source": "known",
                        "status_code": get_fp["status_code"] if get_fp else None,
                        "content_type": get_fp["content_type"] if get_fp else "",
                        "response_size": get_fp["response_size"] if get_fp else 0,
                        "content_hash": get_fp["content_hash"] if get_fp else None,
                        "get_matches_baseline": get_is_baseline,
                        "post_status_code": post_fp["status_code"] if post_fp else None,
                        "post_response_size": post_fp["response_size"] if post_fp else None,
                        "post_content_hash": post_fp["content_hash"] if post_fp else None,
                        "post_matches_baseline": post_is_baseline,
                        "post_differs_from_get": post_differs,
                        "requires_post": requires_post,
                        "is_catch_all": is_catch_all,
                    }
                    if error:
                        rec["error"] = error
                    found.append(rec)

                    if requires_post:
                        console.print(f"[green]    ↳ {path}: POST-only real endpoint (requires_post)[/green]")
                    elif is_catch_all:
                        console.print(f"[yellow]    ↳ {path}: matches catch-all baseline (GET+POST) — flagged is_catch_all[/yellow]")
        except Exception as e:
            console.print(f"[dim]  Known-endpoint probing error: {e}[/dim]")

        console.print(f"[green]  ✓ {len(found)} known endpoint(s) queued for method/auth/param testing[/green]")
        return found

    # ------------------------------------------------------------------
    def run_full(self, wordlist: list[str] | None = None, max_fuzz_paths: int = 30, fuzz_timeout_sec: float = 120.0, known_endpoints: list[str] | None = None) -> dict:
        """Run the entire enumeration pipeline in sequence and return everything.
        Global timeout of 180s for the entire pipeline — if exceeded in any step,
        that step is cut short and the next step proceeds. Always returns results.

        Args:
            wordlist: Custom wordlist (defaults to COMMON_API_PATHS + FRAMEWORK_PATHS)
            max_fuzz_paths: Limit fuzzing to this many of the most common paths (default 30)
            fuzz_timeout_sec: Timeout for fuzzing phase in seconds (default 120)
            known_endpoints: User-supplied real endpoints (e.g. from a CLI flag or
                config). When provided, these are probed FIRST and placed at the
                head of the endpoint list, so method/auth/parameter/CORS testing
                prioritizes them before the generic wordlist. When omitted,
                behavior is unchanged (generic wordlist fuzzing only).
        """
        wordlist = wordlist if wordlist is not None else DEFAULT_WORDLIST
        wordlist = wordlist[:max_fuzz_paths]
        known_endpoints = known_endpoints or []

        # Global timeout: 180 seconds for entire run_full
        GLOBAL_TIMEOUT = 180.0
        run_start = time.time()

        console.print("[bold cyan]  🔎 API Enumerator: full pipeline starting...[/bold cyan]")
        console.print(f"[dim]  (fuzzing {len(wordlist)} paths, global timeout {GLOBAL_TIMEOUT}s)[/dim]")

        # Calibrate the soft-404/catch-all baseline BEFORE any fuzzing, so every
        # subsequent probe can be compared against a known negative.
        self.calibrate_baseline()

        base_paths = self.discover_base_paths()

        all_endpoints: list[dict] = []

        # Known endpoints go FIRST — probed directly and placed at the head of the
        # list so downstream analysis (which slices all_endpoints[:N]) prioritizes
        # the real endpoints over generic wordlist hits.
        known_seen: set[str] = set()
        if known_endpoints:
            for ep in self.probe_known_endpoints(known_endpoints, timeout_sec=fuzz_timeout_sec, start_time=run_start):
                all_endpoints.append(ep)
                known_seen.add(ep["path"])

        # Base paths that just echo the catch-all baseline aren't real API roots;
        # fuzzing under them only reproduces the soft-404. Fuzz only the ones that
        # returned something distinct, falling back to the site root otherwise.
        real_base_paths = [b for b in base_paths if not b.get("matches_baseline")]
        for base_path in (real_base_paths or [{"path": "", "status_code": None, "content_type": ""}]):
            found = self.fuzz_endpoints(
                base_path["path"],
                wordlist,
                timeout_sec=fuzz_timeout_sec,
                start_time=run_start
            )
            # Don't let a fuzz hit duplicate a known endpoint already at the head.
            all_endpoints.extend(f for f in found if f["path"] not in known_seen)

        # Analysis phase with per-step limits and global timeout
        methods: dict = {}
        auth_results: dict = {}
        parameters: dict = {}
        cors_results: dict = {}

        # Step 1: Method enumeration (max 20 endpoints)
        max_methods_endpoints = 20
        endpoints_for_methods = all_endpoints[:max_methods_endpoints]
        if endpoints_for_methods:
            console.print(f"[cyan]  Method enumeration: testing {len(endpoints_for_methods)} endpoint(s)...[/cyan]")
            for idx, endpoint in enumerate(endpoints_for_methods, 1):
                if time.time() - run_start > GLOBAL_TIMEOUT:
                    console.print(f"[yellow]  ⚠ Global timeout exceeded after {idx-1}/{len(endpoints_for_methods)} methods[/yellow]")
                    break
                if idx % 5 == 0:
                    console.print(f"[cyan]    Method enumeration: {idx}/{len(endpoints_for_methods)} endpoints...[/cyan]")
                path = endpoint["path"]
                methods[path] = self.enumerate_methods(path, timeout_sec=GLOBAL_TIMEOUT, start_time=run_start)

        # Step 2: Auth testing (max 15 endpoints)
        max_auth_endpoints = 15
        endpoints_for_auth = all_endpoints[:max_auth_endpoints]
        if endpoints_for_auth:
            console.print(f"[cyan]  Auth testing: testing {len(endpoints_for_auth)} endpoint(s)...[/cyan]")
            for idx, endpoint in enumerate(endpoints_for_auth, 1):
                if time.time() - run_start > GLOBAL_TIMEOUT:
                    console.print(f"[yellow]  ⚠ Global timeout exceeded after {idx-1}/{len(endpoints_for_auth)} auth tests[/yellow]")
                    break
                if idx % 5 == 0:
                    console.print(f"[cyan]    Auth testing: {idx}/{len(endpoints_for_auth)} endpoints...[/cyan]")
                path = endpoint["path"]
                # POST-only real endpoints (and any where POST reached a distinct
                # response) must be auth-tested with POST + JSON, not GET.
                use_post = bool(endpoint.get("requires_post") or endpoint.get("post_differs_from_get"))
                auth_results[path] = self.test_auth(path, use_post=use_post, timeout_sec=GLOBAL_TIMEOUT, start_time=run_start)

        # Step 2b: Sampled auth re-verification (max 5 endpoints). A single
        # no-auth/valid-auth comparison is unreliable against APIs whose body
        # rotates on its own timing regardless of auth state — that would show
        # up as test_auth() reporting "auth enforced" or an indeterminate
        # result even though auth changed nothing. Re-check those cases with
        # multiple interleaved samples before trusting the verdict.
        auth_sampled_results: dict = {}
        max_sampled_endpoints = 5
        if self.auth_token:
            endpoints_to_reverify = [
                ep for ep in endpoints_for_auth
                if not auth_results.get(ep["path"], {}).get("matches_baseline")
            ][:max_sampled_endpoints]
            if endpoints_to_reverify:
                console.print(f"[cyan]  Auth testing (sampled): re-verifying {len(endpoints_to_reverify)} endpoint(s)...[/cyan]")
            for idx, endpoint in enumerate(endpoints_to_reverify, 1):
                if time.time() - run_start > GLOBAL_TIMEOUT:
                    console.print(f"[yellow]  ⚠ Global timeout exceeded after {idx-1}/{len(endpoints_to_reverify)} sampled auth tests[/yellow]")
                    break
                path = endpoint["path"]
                use_post = bool(endpoint.get("requires_post") or endpoint.get("post_differs_from_get"))
                auth_sampled_results[path] = self.test_auth_sampled(
                    path, use_post=use_post, n_samples=8, delay_ms=200,
                    timeout_sec=GLOBAL_TIMEOUT, start_time=run_start,
                )

        # Step 3: Parameter discovery (max 10 endpoints)
        max_param_endpoints = 10
        endpoints_for_params = all_endpoints[:max_param_endpoints]
        if endpoints_for_params:
            console.print(f"[cyan]  Parameter discovery: testing {len(endpoints_for_params)} endpoint(s)...[/cyan]")
            for idx, endpoint in enumerate(endpoints_for_params, 1):
                if time.time() - run_start > GLOBAL_TIMEOUT:
                    console.print(f"[yellow]  ⚠ Global timeout exceeded after {idx-1}/{len(endpoints_for_params)} parameter scans[/yellow]")
                    break
                if idx % 5 == 0:
                    console.print(f"[cyan]    Parameter discovery: {idx}/{len(endpoints_for_params)} endpoints...[/cyan]")
                path = endpoint["path"]
                parameters[path] = self.discover_parameters(path, timeout_sec=GLOBAL_TIMEOUT, start_time=run_start)

        # Step 4: CORS testing (max 10 endpoints)
        max_cors_endpoints = 10
        endpoints_for_cors = all_endpoints[:max_cors_endpoints]
        if endpoints_for_cors:
            console.print(f"[cyan]  CORS testing: testing {len(endpoints_for_cors)} endpoint(s)...[/cyan]")
            for idx, endpoint in enumerate(endpoints_for_cors, 1):
                if time.time() - run_start > GLOBAL_TIMEOUT:
                    console.print(f"[yellow]  ⚠ Global timeout exceeded after {idx-1}/{len(endpoints_for_cors)} CORS tests[/yellow]")
                    break
                if idx % 5 == 0:
                    console.print(f"[cyan]    CORS testing: {idx}/{len(endpoints_for_cors)} endpoints...[/cyan]")
                path = endpoint["path"]
                cors_results[path] = self.test_cors(path, timeout_sec=GLOBAL_TIMEOUT, start_time=run_start)

        # Always build results, even if incomplete
        self.results = {
            "target_url": self.target_url,
            "baseline": self.baseline,
            "base_paths": base_paths,
            "endpoints": all_endpoints,
            "methods": methods,
            "auth": auth_results,
            "auth_sampled": auth_sampled_results,
            "parameters": parameters,
            "cors": cors_results,
        }

        elapsed = time.time() - run_start
        console.print(
            f"[green]  ✓ API enumeration complete: {len(base_paths)} base path(s), "
            f"{len(all_endpoints)} endpoint(s) discovered ({elapsed:.1f}s)[/green]"
        )
        return self.results
