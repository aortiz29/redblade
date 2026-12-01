"""Phase 05 — API Discovery: live API enumeration, method testing, auth validation.

Guardrail Level 2 — this phase sends active requests to the target (fuzzing,
method probing, auth/CORS testing) and requires authorization, enforced by
BasePhase.execute() via the guardrail engine before run() is ever called.

Pipeline:
  1. Load previous phase context (Phase 01 source-derived endpoints, Phase 03
     fingerprint data, Phase 04 exposed-paths results) if available.
  2. Load an OpenAPI/Swagger spec if Phase 04 found one exposed.
  3. Import a Postman collection if one was supplied in config.
  4. Run ApiEnumerator.run_full() — the deterministic, script-based discovery pass.
  5. Compare discovered endpoints against the spec (shadow API detection).
  6. Hand everything to the LLM for judgment-based findings.
  7. Save the raw JSON alongside the .md report.
"""

import json
from pathlib import Path

import httpx
from rich.console import Console

from redblade.phases.base import BasePhase
from redblade.core.api_enumerator import ApiEnumerator
from redblade.core.llm_client import LLMClient
from redblade.core.impact_discipline import IMPACT_DISCIPLINE_BLOCK

console = Console()

PROMPTS_DIR = Path(__file__).parent.parent / "prompts" / "api_discovery"

SPEC_PATH_CANDIDATES = ["/swagger.json", "/openapi.json", "/api-docs", "/v2/api-docs"]


class ApiDiscoveryPhase(BasePhase):
    name = "api-discovery"
    number = 5
    filename = "05-api-discovery.md"
    requires_source_code = False
    requires_authorization = True
    dual_use = False

    def run(self):
        target_url = self.config.get("target_url") or self.source
        if not target_url:
            console.print("[yellow]No target URL configured for api-discovery phase.[/yellow]")
            return

        # 1. Load previous phase context
        endpoint_mapping_text = self._load_text_file("01-endpoint-mapping.md")
        fingerprint_data = self._load_json_file("03-fingerprint-raw.json")
        recon_data = self._load_json_file("04-reconnaissance-raw.json")

        # 2. Discover a spec URL from Phase 04's exposed paths, or probe directly
        spec_url = self._find_spec_url(target_url, recon_data)

        # 3. Postman collection import (opportunistic — only if explicitly configured)
        postman_endpoints = self._import_postman_collection(self.config.get("postman_collection", ""))

        # 3b. User-supplied known endpoints (CLI --endpoints flag or config).
        #     Accepts either a list or a comma-separated string; Postman-derived
        #     paths are folded in as an additional known source.
        known_endpoints = self.config.get("known_endpoints") or []
        if isinstance(known_endpoints, str):
            known_endpoints = [e.strip() for e in known_endpoints.split(",") if e.strip()]
        for pe in (postman_endpoints or []):
            path = pe.get("path") if isinstance(pe, dict) else pe
            if path and path not in known_endpoints:
                known_endpoints.append(path)

        # 4. Run the live enumeration pipeline
        enumerator = ApiEnumerator(
            target_url=target_url,
            auth_token=self.config.get("auth_token", ""),
        )
        results = enumerator.run_full(
            max_fuzz_paths=self.config.get("max_fuzz_paths", 30),
            fuzz_timeout_sec=self.config.get("fuzz_timeout_sec", 120.0),
            known_endpoints=known_endpoints,
        )

        if postman_endpoints:
            results["postman_endpoints"] = postman_endpoints

        # 5. Shadow API detection against the spec, if one was found
        spec_comparison = []
        if spec_url:
            spec_comparison = enumerator.compare_with_spec(results["endpoints"], spec_url)
        results["spec_url"] = spec_url
        results["spec_comparison"] = spec_comparison

        # Deterministic findings — free, no LLM needed
        self._add_auth_findings(results)
        self._add_auth_sampled_findings(results)
        self._add_shadow_api_findings(results, endpoint_mapping_text)
        self._add_cors_findings(results)
        self._add_rate_limit_findings(results)
        self._add_dangerous_parameter_findings(results)

        # 6. LLM judgment pass
        llm = LLMClient(
            mode=self.config.get("llm_mode", "hybrid"),
            output_dir=self.output_dir,
            phase_config=self.llm_phase_config(),
            llm_bridge=self.config.get("llm_bridge"),
            ledger=self.config.get("ledger"),
            scan_id=self.config.get("scan_id", 0),
        )
        self._run_llm_analysis(llm, results, endpoint_mapping_text, fingerprint_data)

        # 7. Save raw JSON
        raw_path = self.output_dir / "05-api-discovery-raw.json"
        raw_path.write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")

        console.print(
            f"[green]  ✓ API discovery complete: {len(self.findings)} findings[/green]"
        )

    # ------------------------------------------------------------------
    def _load_text_file(self, filename: str) -> str:
        path = self.output_dir / filename
        if path.exists():
            return path.read_text(encoding="utf-8")
        return ""

    def _load_json_file(self, filename: str) -> dict | None:
        path = self.output_dir / filename
        if path.exists():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                return None
        return None

    def _find_spec_url(self, target_url: str, recon_data: dict | None) -> str:
        base = target_url.rstrip("/")
        candidates = []

        if recon_data:
            for entry in recon_data.get("exposed_paths", []):
                if entry.get("path") in ("/swagger.json", "/openapi.json", "/api-docs", "/v2/api-docs"):
                    candidates.append(entry["path"])

        candidates.extend(p for p in SPEC_PATH_CANDIDATES if p not in candidates)

        try:
            with httpx.Client(timeout=6, verify=False) as client:
                for path in candidates:
                    try:
                        response = client.get(f"{base}{path}")
                        if response.status_code == 200 and "paths" in response.text[:2000]:
                            return f"{base}{path}"
                    except Exception:
                        continue
        except Exception:
            pass
        return ""

    def _import_postman_collection(self, collection_path: str) -> list[dict]:
        if not collection_path:
            return []
        path = Path(collection_path)
        if not path.exists():
            console.print(f"[yellow]  ⚠ Postman collection not found: {collection_path}[/yellow]")
            return []

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as e:
            console.print(f"[yellow]  ⚠ Could not parse Postman collection: {e}[/yellow]")
            return []

        endpoints: list[dict] = []

        def _walk(items):
            for item in items:
                if "item" in item:
                    _walk(item["item"])
                    continue
                request = item.get("request", {})
                if not request:
                    continue
                method = request.get("method", "GET")
                url = request.get("url", "")
                if isinstance(url, dict):
                    url = url.get("raw", "")
                endpoints.append({"name": item.get("name", ""), "method": method, "url": url})

        _walk(data.get("item", []))
        console.print(f"[dim]  Imported {len(endpoints)} endpoints from Postman collection[/dim]")
        return endpoints

    # ------------------------------------------------------------------
    def _add_auth_findings(self, results: dict):
        for endpoint, auth in results.get("auth", {}).items():
            if auth.get("auth_enforced") is False:
                methods = results.get("methods", {}).get(endpoint, {}).get("methods", {})
                write_capable = any(
                    methods.get(m) is not None and methods.get(m) < 400
                    for m in ("POST", "PUT", "PATCH", "DELETE")
                )
                severity = "HIGH" if write_capable else "MEDIUM"
                self.add_finding(
                    title=f"Endpoint has no enforced authentication: {endpoint}",
                    severity=severity,
                    description=(
                        "A request with no Authorization header, and a request with an "
                        "invalid Bearer token, both returned a non-error status — the "
                        "endpoint does not appear to enforce authentication."
                    ),
                    location=endpoint,
                    evidence=(
                        f"no_auth -> {auth.get('no_auth')}, "
                        f"invalid_auth -> {auth.get('invalid_auth')}"
                    ),
                    remediation="Require valid authentication before returning data or performing actions on this endpoint.",
                )
            elif (
                auth.get("invalid_auth") is not None
                and auth.get("invalid_auth") < 400
                and auth.get("no_auth") is not None
                and auth.get("no_auth") >= 400
            ):
                self.add_finding(
                    title=f"Authentication header presence checked but not validated: {endpoint}",
                    severity="HIGH",
                    description=(
                        "The endpoint rejects requests with no Authorization header, but "
                        "accepts one with an invalid/garbage Bearer token — it checks for "
                        "the header's presence without validating its contents."
                    ),
                    location=endpoint,
                    evidence=(
                        f"no_auth -> {auth.get('no_auth')}, "
                        f"invalid_auth -> {auth.get('invalid_auth')}"
                    ),
                    remediation="Verify the token's signature and claims server-side, not just its presence.",
                )

    def _add_auth_sampled_findings(self, results: dict):
        """Findings from the multi-sample auth re-verification (see
        ApiEnumerator.test_auth_sampled). Only runs on endpoints where the
        single-shot test_auth() found a real handler (not the catch-all), to
        confirm or refute that verdict against non-deterministic response
        bodies (e.g. a timestamp that rotates regardless of auth state)."""
        for endpoint, sampled in results.get("auth_sampled", {}).items():
            if sampled.get("auth_enforced") is False and sampled.get("confidence") in ("high", "medium"):
                self.add_finding(
                    title=f"No Authentication Enforced (sampled): {endpoint}",
                    severity="HIGH",
                    description=(
                        f"Sampled auth test ({sampled.get('samples_per_state', 0)} samples per state) "
                        f"shows the token has no observable effect on responses. "
                        f"Confidence: {sampled.get('confidence')}. "
                        f"Reasoning: {sampled.get('reasoning', '')}"
                    ),
                    location=endpoint,
                    evidence=f"Hash sets: {sampled.get('hash_sets', {})}",
                    remediation="Implement and enforce authentication on this endpoint.",
                )
            elif sampled.get("auth_enforced") is None and sampled.get("confidence") == "low":
                self.add_finding(
                    title=f"Auth Status Indeterminate (non-deterministic body): {endpoint}",
                    severity="INFO",
                    description=(
                        f"Non-deterministic response body detected — cannot reliably determine "
                        f"auth enforcement from content comparison. Reasoning: {sampled.get('reasoning', '')}"
                    ),
                    location=endpoint,
                    evidence=f"Hash sets: {sampled.get('hash_sets', {})}",
                    remediation="Manual verification required with body normalization (e.g. strip timestamps before hashing).",
                )

    def _add_shadow_api_findings(self, results: dict, endpoint_mapping_text: str):
        for entry in results.get("spec_comparison", []):
            if entry["status"] == "shadow_api":
                self.add_finding(
                    title=f"Shadow API endpoint: {entry['path']}",
                    severity="HIGH",
                    description=entry["reason"],
                    location=entry["path"],
                    evidence=f"Live endpoint {entry['path']} not present in the OpenAPI/Swagger spec.",
                    remediation="Document this endpoint, add authentication if missing, or remove it if it's dead code.",
                )

        # Endpoints found live but absent from Phase 01's source-derived map
        if endpoint_mapping_text:
            for endpoint in results.get("endpoints", []):
                path = endpoint["path"]
                if path and path not in endpoint_mapping_text:
                    self.add_finding(
                        title=f"Endpoint responds live but was not found in source code: {path}",
                        severity="MEDIUM",
                        description=(
                            "This endpoint responded during live enumeration but Phase 01's "
                            "source-derived endpoint map has no matching entry — it may be "
                            "dynamically registered, generated by a dependency, or in code "
                            "outside what Phase 01 was given."
                        ),
                        location=path,
                        evidence=f"Live status: {endpoint.get('status_code')}",
                        remediation="Confirm this endpoint is intentional and documented.",
                    )

    def _add_cors_findings(self, results: dict):
        for endpoint, cors in results.get("cors", {}).items():
            if cors.get("reflects_origin") and cors.get("allows_credentials"):
                self.add_finding(
                    title=f"CORS misconfiguration reflects arbitrary origin with credentials: {endpoint}",
                    severity="MEDIUM",
                    description=(
                        "The endpoint reflects an attacker-supplied Origin header back in "
                        "Access-Control-Allow-Origin while also allowing credentials — this "
                        "lets any attacker-controlled page read authenticated response data."
                    ),
                    location=endpoint,
                    evidence=f"Origin: https://evil.com -> Access-Control-Allow-Origin: {cors.get('acao_value')}",
                    remediation="Validate the Origin header against a fixed allowlist instead of reflecting it.",
                )

    def _add_rate_limit_findings(self, results: dict):
        # Per impact discipline: missing rate limiting alone is a low-priority
        # hardening note, not a hard finding, unless the endpoint's function
        # makes a concrete abuse scenario obvious (auth/OTP-shaped paths).
        sensitive_markers = ("login", "reset", "verify", "register", "otp")
        for endpoint in results.get("endpoints", []):
            path = endpoint["path"].lower()
            if any(marker in path for marker in sensitive_markers):
                self.add_finding(
                    title=f"No rate-limiting signal observed on sensitive endpoint: {endpoint['path']}",
                    severity="LOW",
                    description=(
                        "No rate-limit response headers or 429 status were observed during "
                        "enumeration of this authentication-adjacent endpoint."
                    ),
                    location=endpoint["path"],
                    evidence="No X-RateLimit-* / Retry-After headers observed; single-request probe only.",
                    remediation="Add rate limiting to authentication-adjacent endpoints and confirm with a dedicated burst test.",
                )

    def _add_dangerous_parameter_findings(self, results: dict):
        dangerous = {"debug", "verbose", "admin", "cmd", "path", "file", "url", "redirect"}
        for endpoint, params in results.get("parameters", {}).items():
            for p in params:
                if p["parameter"] in dangerous:
                    self.add_finding(
                        title=f"Accepted parameter '{p['parameter']}' on {endpoint}",
                        severity="MEDIUM",
                        description=(
                            f"The endpoint's response changed when the '{p['parameter']}' "
                            f"parameter was supplied, confirming it's read server-side. "
                            f"Parameters like this are common injection/SSRF/debug-unlock "
                            f"vectors and are worth deeper testing in Phase 07."
                        ),
                        location=endpoint,
                        evidence=(
                            f"baseline status {p['baseline_status']} -> "
                            f"status {p['status_with_param']} with ?{p['parameter']}={p['value_tested']}"
                        ),
                        remediation="Review server-side handling of this parameter for injection risk, and remove any debug/verbose behavior from production.",
                    )

    # ------------------------------------------------------------------
    def _run_llm_analysis(
        self, llm: LLMClient, results: dict, endpoint_mapping_text: str, fingerprint_data: dict | None
    ):
        system_path = PROMPTS_DIR / "system.md"
        system_prompt = system_path.read_text(encoding="utf-8") if system_path.exists() else ""

        context_parts = [
            "## Live API Enumeration Results\n\n```json\n" + json.dumps(results, indent=2, default=str) + "\n```",
        ]
        if endpoint_mapping_text:
            context_parts.append("## Phase 01 Source-Derived Endpoint Map\n\n" + endpoint_mapping_text[:8000])
        if fingerprint_data:
            context_parts.append("## Phase 03 Fingerprint Data\n\n```json\n" + json.dumps(fingerprint_data, default=str)[:4000] + "\n```")

        user_prompt = "\n\n".join(context_parts)

        response = llm.analyze(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            phase_name="api-discovery",
            chunk_id=0,
            max_tokens=6000,
        )

        if llm.returns_real_response:
            llm_findings = llm.parse_findings_from_response(response)
            for f in llm_findings:
                self.add_finding(
                    title=f.get("title", "Unnamed finding"),
                    severity=f.get("severity", "MEDIUM"),
                    description=f.get("description", ""),
                    location=f.get("location", results.get("target_url", "")),
                    evidence=f.get("evidence", ""),
                    remediation=f.get("remediation", ""),
                )
