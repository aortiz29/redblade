"""InfraScanLeadExtractor — the validated infra-scan structured-output logic.

This is the lead/coverage/artifact logic that used to live inline in
``modules/native.py``, lifted VERBATIM into a per-phase extractor so the generic
``PhaseModule`` stays phase-agnostic. Nothing about the rules changed: the same
nmap -oX / nuclei -jsonl parsing, the same v2.1 lead rules and dedup, the same
coverage, the same artifacts, and the same "did a primary tool actually run?"
completion refinement. The infra-scan run over the recorded Symfonos raw still
yields exactly the two clean leads (Postfix:25 unknown-version + build-properties)
— see tests/test_phase_module_symfonos.py.

Philosophy (unchanged): a lead marks AMBIGUITY about the target (not identified /
no version / no fingerprint / exposed file), NEVER a mismatch against a hardcoded
table. An almost-empty expediente on a fully identified host is CORRECT. Parsing
is over structured output (nmap XML, nuclei JSONL), not text. Dedup runs before
anything is emitted.

Rules (each over structured fields):
  1 unidentified-service : open port, no/empty/"unknown" service name, or empty product.
  2 unknown-version      : product known but no version string.
  3 imprecise-version    : version with a range/wildcard (e.g. "3.X - 4.X").
  4 open-no-fingerprint  : state open|filtered, or service tcpwrapped.
  5 nuclei-exposure      : nuclei hit on an exposure/disclosure/config/backup/files
                           template (never a mere '*-detect').

Dedup before emitting:
  - nmap ambiguity leads are NOT deduped against findings (orthogonal concern):
    Postfix:25 unknown-version survives even though :25 has findings.
  - a product is collapsed across ports into ONE lead; if ANY instance of that
    product has a pinned version, the unknown/imprecise ones are suppressed.
  - a nuclei exposure hit IS deduped against findings by canonical host:port,
    EXCEPT a path-specific exposure (a real URL path), which always survives.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from redblade.orchestrator.contract import (
    Artifact,
    CompletionReason,
    Finding,
    Lead,
)
from redblade.orchestrator.modules.lead_extractors.base import PhaseLeadExtractor

# Raw-output filename the infra-scan phase writes (verbatim scan_results).
RAW_JSON_NAME = "09-infra-scan-raw.json"


class InfraScanLeadExtractor(PhaseLeadExtractor):
    """Structured-output extractor for ``InfraScanPhase``.

    All methods are pure given their inputs (the loaded ``scan_results`` dict),
    except ``artifacts`` which also writes per-tool verbatim stdout to disk — the
    same side effect the native module always had.
    """

    produces_leads = True

    # --------------------------------------------------------------- submit cfg
    def submit_config(self) -> dict[str, Any]:
        # Ask infra_scan for the ADDITIVE structured outputs (nmap -oX,
        # nuclei -jsonl) that v2 lead extraction parses. Opt-in: only the module
        # path sets this, so the pipeline/UI behaviour is unchanged.
        return {"structured_leads": True}

    # ------------------------------------------------------------------- load
    def load(self, output_dir: Path) -> dict[str, Any]:
        raw_path = output_dir / RAW_JSON_NAME
        if not raw_path.exists():
            return {}
        try:
            data = json.loads(raw_path.read_text(encoding="utf-8"))
            return data.get("scan_results", {}) or {}
        except Exception:
            return {}

    # -------------------------------------------------------------- artifacts
    def artifacts(
        self, output_dir: Path, loaded: Any, module_name: str
    ) -> list[Artifact]:
        """One combined Artifact (the verbatim 09-infra-scan-raw.json) plus one
        per tool, each pointing at the raw stdout saved on disk."""
        scan_results: dict[str, Any] = loaded or {}
        artifacts: list[Artifact] = []
        raw_path = output_dir / RAW_JSON_NAME

        # Combined raw file — the canonical evidence the phase already wrote.
        artifacts.append(Artifact(
            ref=f"{module_name}:infra-scan-raw",
            path=str(raw_path) if raw_path.exists() else None,
            tool="infra-scan",
            description="Verbatim scan_results for all infra-scan tools (as written by the phase).",
            media_type="application/json",
        ))

        # Per-tool verbatim stdout, written out so each has its own ref/path.
        raw_dir = output_dir / module_name / "raw"
        for tool, result in scan_results.items():
            if not isinstance(result, dict):
                continue
            output = result.get("output", "") or ""
            tool_path: str | None = None
            try:
                raw_dir.mkdir(parents=True, exist_ok=True)
                p = raw_dir / f"{tool}.txt"
                p.write_text(output, encoding="utf-8")  # verbatim, no normalization
                tool_path = str(p)
            except Exception:
                tool_path = None
            artifacts.append(Artifact(
                ref=f"{module_name}:{tool}",
                path=tool_path,
                tool=tool,
                description=f"Verbatim stdout from {tool}.",
                content=output if tool_path is None else None,
                media_type="text/plain",
            ))
        return artifacts

    # ------------------------------------------------------------------ leads
    def leads(
        self,
        loaded: Any,
        findings: list[Finding],
        host: str,
        raw_ref: str,
        module_name: str,
    ) -> list[Lead]:
        scan_results: dict[str, Any] = loaded or {}
        nmap_xml = (scan_results.get("nmap_xml", {}) or {}).get("output", "") or ""
        nuclei_jsonl = (scan_results.get("nuclei_jsonl", {}) or {}).get("output", "") or ""

        ports = _parse_nmap_xml(nmap_xml)
        finding_ports = _finding_port_set(findings)

        leads: list[Lead] = []
        # nmap ambiguity leads are an ORTHOGONAL concern (can we identify the
        # service?), not a vuln claim, so they are NOT deduped against findings
        # (Fix 3): Postfix:25 unknown-version must survive even though :25 has
        # findings. nuclei exposure leads ARE deduped against findings by
        # canonical host:port (Fix 2).
        leads.extend(self._leads_from_ports(ports, host, raw_ref, module_name))
        leads.extend(
            self._leads_from_nuclei_jsonl(nuclei_jsonl, finding_ports, raw_ref, module_name)
        )
        return leads

    def _leads_from_ports(
        self,
        ports: list["_PortInfo"],
        fallback_host: str,
        raw_ref: str,
        module_name: str,
    ) -> list[Lead]:
        # Which products are pinned (precise version) on at least one open port?
        # Used to suppress unknown/imprecise-version leads for that product.
        product_pinned: set[str] = set()
        for p in ports:
            if p.state == "open" and p.product and p.version and not _is_imprecise_version(p.version):
                product_pinned.add(p.product.lower())

        per_port: list[Lead] = []
        # product_lower -> {"ports": [(host,port,proto)], "reasons": set, "version_samples": []}
        grouped: dict[str, dict[str, Any]] = {}

        for p in ports:
            host = p.host or fallback_host

            # Rule 4: open|filtered or tcpwrapped -> no real fingerprint.
            if p.state == "open|filtered" or p.name == "tcpwrapped":
                per_port.append(Lead(
                    what=f"Port {p.port}/{p.proto} is {p.state}"
                         + (" (tcpwrapped)" if p.name == "tcpwrapped" else "")
                         + " — no usable service fingerprint",
                    where=f"{host}:{p.port}",
                    why_flagged="open-no-fingerprint",
                    hints=[
                        "Probe directly (nc/curl/banner grab) — filtering or a wrapper hid the service.",
                    ],
                    source_module=module_name,
                    raw_ref=raw_ref,
                ))
                continue

            if p.state != "open":
                continue  # closed/filtered -> coverage, not a lead

            name = (p.name or "").lower()
            # Rule 1: no service name / unknown / empty product.
            if name in _UNIDENTIFIED_NAMES or not p.product:
                per_port.append(Lead(
                    what=f"Open port {p.port}/{p.proto} with an unidentified service"
                         + (f" (name='{p.name}')" if p.name else ""),
                    where=f"{host}:{p.port}",
                    why_flagged="unidentified-service",
                    hints=[
                        "nmap -sV got no product here — fingerprint it (banner grab, -sV --version-all).",
                    ],
                    source_module=module_name,
                    raw_ref=raw_ref,
                ))
                continue

            # Product is known from here on. Rule 2 / Rule 3 are product-grouped.
            if not p.version:
                reason = "unknown-version"
            elif _is_imprecise_version(p.version):
                reason = "imprecise-version"
            else:
                continue  # precise version -> identified -> no lead

            g = grouped.setdefault(
                p.product.lower(),
                {"product": p.product, "ports": [], "reasons": set(), "versions": []},
            )
            g["ports"].append((host, p.port, p.proto))
            g["reasons"].add(reason)
            if p.version:
                g["versions"].append(p.version)

        grouped_leads: list[Lead] = []
        for prod_lower, g in grouped.items():
            # Suppress if the product is pinned on some other port.
            if prod_lower in product_pinned:
                continue
            reasons = g["reasons"]
            if reasons == {"unknown-version"}:
                why = "unknown-version"
            elif reasons == {"imprecise-version"}:
                why = "imprecise-version"
            else:
                why = "unknown-or-imprecise-version"
            where = ", ".join(f"{h}:{pt}" for (h, pt, _pr) in g["ports"])
            vers = f" (version seen: {', '.join(g['versions'])})" if g["versions"] else ""
            grouped_leads.append(Lead(
                what=f"'{g['product']}' without a precise version{vers}",
                where=where,
                why_flagged=why,
                hints=[
                    "Pin the exact version (banner, -sV --version-intensity 9) to enable CVE lookup.",
                ],
                source_module=module_name,
                raw_ref=raw_ref,
            ))

        return per_port + grouped_leads

    def _leads_from_nuclei_jsonl(
        self, nuclei_jsonl: str, finding_ports: set[int], raw_ref: str, module_name: str
    ) -> list[Lead]:
        # Fix 1: a nuclei hit becomes a lead ONLY if its template is an
        # information-disclosure / exposure / exposed-file class (by tag or name).
        # Severity band is irrelevant — the info/unknown run is full of detection
        # ('*-detect') and header/method hygiene noise that is NOT a thread to
        # pull. The real signal at Symfonos was build-properties (an exposed
        # config file). See `_is_exposure_hit`.
        leads: list[Lead] = []
        seen: set[tuple[str, str]] = set()
        for hit in _parse_nuclei_jsonl(nuclei_jsonl):
            tid = str(hit.get("template-id") or hit.get("templateID") or hit.get("template") or "?")
            if not _is_exposure_hit(tid, hit):
                continue
            where = str(hit.get("matched-at") or hit.get("matched_at") or hit.get("host") or "")
            key = (tid, where)
            if key in seen:
                continue
            seen.add(key)
            # Fix 2: dedup against findings by CANONICAL host:port (http -> :80,
            # https -> :443, explicit :port kept). But EXEMPT path-specific
            # exposures: a real URL path (e.g. /manual/style/build.properties)
            # points at a specific file the port-level finding may not cover, so
            # it survives even when that port already has findings. Only bare
            # host/port-level hits (path "" or "/") are deduped.
            _hostport, port, path = _canonical_hostport(where)
            path_specific = path not in ("", "/")
            if not path_specific and port is not None and port in finding_ports:
                continue
            info = hit.get("info") or {}
            sev = str(info.get("severity", "")).lower().strip() or "info"
            leads.append(Lead(
                what=f"Nuclei exposure hit: {tid}",
                where=where,
                why_flagged="nuclei-exposure",
                hints=[
                    f"Template '{tid}' flags exposed info/files ({sev}) — fetch it and confirm what it leaks.",
                ],
                source_module=module_name,
                raw_ref=raw_ref,
            ))
        return leads

    # --------------------------------------------------------------- coverage
    def coverage(self, loaded: Any) -> dict[str, Any]:
        """Run telemetry — NOT leads. Keeps closed ports / nuclei volume out of
        the expediente so leads[] stays clean."""
        scan_results: dict[str, Any] = loaded or {}
        nmap_xml = (scan_results.get("nmap_xml", {}) or {}).get("output", "") or ""
        nuclei_jsonl = (scan_results.get("nuclei_jsonl", {}) or {}).get("output", "") or ""
        ports = _parse_nmap_xml(nmap_xml)

        open_ports = [p for p in ports if p.state == "open"]
        closed_or_filtered = [p for p in ports if p.state not in ("open", "open|filtered")]
        nuclei_hits = _parse_nuclei_jsonl(nuclei_jsonl)

        return {
            "ports_open": len(open_ports),
            "ports_closed_or_filtered": len(closed_or_filtered),
            "nuclei_structured_hits": len(nuclei_hits),
            "structured_output_present": bool(nmap_xml) or bool(nuclei_jsonl),
            # TODO(coverage): nuclei template runtime-error count and the nuclei
            # tool version need the MCP to return stderr (it returns stdout only).
            "nuclei_template_errors": None,
            "nuclei_version": None,
        }

    # ------------------------------------------------------- completion refine
    def refine_completion(
        self, loaded: Any, base: CompletionReason
    ) -> CompletionReason:
        """Only called when base == COMPLETED (no exception, authorized). Narrow
        to FAILED when infra-scan really produced nothing usable."""
        scan_results: dict[str, Any] = loaded or {}

        # No raw output at all -> the phase produced nothing -> failed.
        if not scan_results:
            return CompletionReason.FAILED

        # failed if the Kali MCP did not respond or a tool blew up: any PRIMARY
        # tool that did not succeed counts (in manual/no-MCP mode every tool
        # returns success=False with "Kali MCP not connected", which preflight
        # should have caught first). The ADDITIVE structured runs (nmap_xml,
        # nuclei_jsonl) are best-effort for leads only — their failure must not
        # fail the whole run, so they are excluded here.
        primary = [
            scan_results[t] for t in ("nuclei", "nmap")
            if isinstance(scan_results.get(t), dict)
        ]
        if primary and any(not r.get("success", False) for r in primary):
            return CompletionReason.FAILED

        return CompletionReason.COMPLETED


# ---------------------------------------------------------------------------
# Structured-output parsing helpers (module-level, pure functions).
# Lifted verbatim from the former modules/native.py.
# ---------------------------------------------------------------------------

@dataclass
class _PortInfo:
    host: str
    port: int
    proto: str
    state: str        # "open", "open|filtered", "filtered", "closed", ...
    name: str         # service name attr (ssh, http, tcpwrapped, ...)
    product: str
    version: str
    method: str       # "table" (port-table guess) or "probed" (-sV fingerprint)


# A service name that nmap could not resolve -> ambiguous.
_UNIDENTIFIED_NAMES = {"", "unknown", "tcpwrapped"}

# A version string that is a range/wildcard rather than a pinned value, e.g.
# "3.X", "2.2 - 2.4", "1.0 or later".
_IMPRECISE_VERSION_RE = re.compile(
    r"\d+\.[\d.]*[xX]"            # 3.X, 4.0.X
    r"|\d[\d.]*\s*[-–]\s*\d"  # 2.2 - 2.4  (hyphen or en-dash)
    r"|\bor\s+(?:later|earlier|above|below|newer|older)\b",
    re.IGNORECASE,
)

# Ports referenced inside a finding's text (host:PORT or PORT/tcp).
_PORT_IN_TEXT_RE = re.compile(r":(\d{1,5})\b|\b(\d{1,5})/(?:tcp|udp)\b", re.IGNORECASE)


def _is_imprecise_version(version: str) -> bool:
    return bool(version and _IMPRECISE_VERSION_RE.search(version))


def _parse_nmap_xml(xml_text: str) -> list[_PortInfo]:
    """Parse nmap -oX output into a list of _PortInfo. Returns [] on any error
    (missing/empty/truncated XML), so leads just come back empty."""
    if not xml_text or "<" not in xml_text:
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    out: list[_PortInfo] = []
    for host_el in root.findall("host"):
        host = ""
        for addr in host_el.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                host = addr.get("addr", "")
                break
        ports_el = host_el.find("ports")
        if ports_el is None:
            continue
        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            svc_el = port_el.find("service")
            try:
                portid = int(port_el.get("portid", "0"))
            except ValueError:
                continue
            out.append(_PortInfo(
                host=host,
                port=portid,
                proto=port_el.get("protocol", "tcp"),
                state=(state_el.get("state", "") if state_el is not None else ""),
                name=(svc_el.get("name", "") if svc_el is not None else ""),
                product=(svc_el.get("product", "") if svc_el is not None else ""),
                version=(svc_el.get("version", "") if svc_el is not None else ""),
                method=(svc_el.get("method", "") if svc_el is not None else ""),
            ))
    return out


def _parse_nuclei_jsonl(jsonl_text: str) -> list[dict[str, Any]]:
    """Parse nuclei -jsonl output (one JSON object per line). Skips blank/bad
    lines rather than failing the whole parse."""
    hits: list[dict[str, Any]] = []
    for line in (jsonl_text or "").splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(obj, dict):
            hits.append(obj)
    return hits


def _finding_port_set(findings: list[Finding]) -> set[int]:
    """Best-effort set of ports referenced by findings (for lead dedup). Parses
    host:PORT / PORT/tcp out of each finding's endpoint and evidence text."""
    ports: set[int] = set()
    for f in findings:
        text = f"{f.endpoint or ''} {f.evidence_text or ''}"
        for m in _PORT_IN_TEXT_RE.finditer(text):
            raw = m.group(1) or m.group(2)
            try:
                p = int(raw)
            except (TypeError, ValueError):
                continue
            if 1 <= p <= 65535:
                ports.add(p)
    return ports


# Template classes worth promoting to a lead: something EXPOSED / DISCLOSED, not
# merely detected. Matched against info.tags and (as a fallback) the template-id.
# A '*-detect' template is never a lead even if a tag coincidentally matches.
_NUCLEI_EXPOSURE_KEYWORDS = {"exposure", "disclosure", "config", "backup", "files"}


def _is_exposure_hit(tid: str, hit: dict[str, Any]) -> bool:
    """True only for information-disclosure / exposure / exposed-file templates.
    Detection templates ('*-detect', tech/discovery) and header/method hygiene
    (missing-security-headers, options-method, waf-detect, apache-detect,
    netbios-udp-detect at Symfonos) are coverage, not a thread to pull."""
    tid_l = (tid or "").lower()
    # Any detection template is excluded outright, whatever its tags say.
    if "-detect" in tid_l or tid_l.endswith("detect"):
        return False

    info = hit.get("info") or {}
    tags_raw = info.get("tags")
    if isinstance(tags_raw, str):
        tags = {t.strip().lower() for t in tags_raw.split(",") if t.strip()}
    elif isinstance(tags_raw, (list, tuple)):
        tags = {str(t).strip().lower() for t in tags_raw}
    else:
        tags = set()

    # Primary signal: an exposure/disclosure/config/backup/files tag
    # (build-properties carries 'exposure','config','files').
    if tags & _NUCLEI_EXPOSURE_KEYWORDS:
        return True
    # Fallback: the keyword appears in the template-id itself (e.g. a
    # "*-config"/"*-backup"/"git-config" template that lacks a clean tag).
    return any(kw in tid_l for kw in _NUCLEI_EXPOSURE_KEYWORDS)


def _canonical_hostport(where: str) -> tuple[str, int | None, str]:
    """Canonicalize a nuclei `where` to (host:port, port, path) for finding dedup.

    http -> :80, https -> :443, an explicit :port is kept; a bare host yields
    port=None. `path` is returned verbatim so callers can exempt path-specific
    exposures (a real URL path is not just a host-level hit)."""
    if not where:
        return ("", None, "")
    raw = where.strip()
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or ""
        path = parsed.path or ""
        if parsed.port:
            port = parsed.port
        elif parsed.scheme == "https":
            port = 443
        elif parsed.scheme == "http":
            port = 80
        else:
            port = None
        hostport = f"{host}:{port}" if port is not None else host
        return (hostport, port, path)

    # No scheme: "host:port", "host:port/path", or a bare host.
    hostpart = raw
    path = ""
    if "/" in raw:
        hostpart, rest = raw.split("/", 1)
        path = "/" + rest
    m = re.search(r":(\d{1,5})$", hostpart)
    if m:
        try:
            port = int(m.group(1))
        except ValueError:
            port = None
        return (hostpart, port, path)
    return (hostpart, None, path)
