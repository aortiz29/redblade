"""Network reconnaissance — DNS, SSL/TLS, HTTP headers, tech detection, WHOIS, port scan.

Shared by Phase 03 (Fingerprint) and Phase 04 (Reconnaissance). Every check here is a
plain script/library call — no LLM involved — so it's free to run and safe to run
repeatedly. The LLM only gets involved downstream, when a phase decides to hand the
consolidated results to an agent for deeper interpretation.
"""

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import dns.resolver
import httpx
import whois as whois_lib
from rich.console import Console

console = Console()

DNS_RECORD_TYPES = ["A", "AAAA", "MX", "TXT", "NS", "SOA", "CNAME", "CAA"]

# 9 security headers to check, keyed by lowercase header name
SECURITY_HEADERS = {
    "strict-transport-security": {"name": "HSTS", "missing_severity": "HIGH"},
    "content-security-policy": {"name": "Content-Security-Policy", "missing_severity": "HIGH"},
    "x-content-type-options": {"name": "X-Content-Type-Options", "missing_severity": "MEDIUM"},
    "x-frame-options": {"name": "X-Frame-Options", "missing_severity": "MEDIUM"},
    "x-xss-protection": {"name": "X-XSS-Protection", "missing_severity": "INFO"},
    "referrer-policy": {"name": "Referrer-Policy", "missing_severity": "LOW"},
    "permissions-policy": {"name": "Permissions-Policy", "missing_severity": "LOW"},
    "cross-origin-opener-policy": {"name": "Cross-Origin-Opener-Policy (COOP)", "missing_severity": "LOW"},
    "cross-origin-resource-policy": {"name": "Cross-Origin-Resource-Policy (CORP)", "missing_severity": "LOW"},
}

# Headers that leak implementation details
INFO_LEAK_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-generator"]

# Cookie name (lowercase) → technology
COOKIE_TECH_MAP = {
    "phpsessid": "PHP",
    "jsessionid": "Java",
    "csrftoken": "Django",
    "sessionid": "Django",
    "django_language": "Django",
    "laravel_session": "Laravel",
    "xsrf-token": "Laravel/Angular",
    "connect.sid": "Express (Node.js)",
    "asp.net_sessionid": "ASP.NET",
    ".aspxauth": "ASP.NET",
    "_rails_session": "Rails",
    "wordpress_logged_in": "WordPress",
    "ci_session": "CodeIgniter",
}

# Response header substring → CDN/WAF product
CDN_WAF_HEADER_MAP = {
    "cf-ray": "Cloudflare",
    "cf-cache-status": "Cloudflare",
    "x-fastly-request-id": "Fastly",
    "fastly-debug-digest": "Fastly",
    "x-amz-cf-id": "Amazon CloudFront",
    "x-amz-cf-pop": "Amazon CloudFront",
    "x-vercel-id": "Vercel",
    "x-vercel-cache": "Vercel",
    "x-sucuri-id": "Sucuri",
    "x-sucuri-cache": "Sucuri",
    "x-akamai-transformed": "Akamai",
    "server-timing": "Akamai",
    "x-cdn": "Generic CDN",
}

# Common ports checked during a passive fingerprint pass — port -> service label
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    8888: "HTTP-Alt2",
    9200: "Elasticsearch",
    27017: "MongoDB",
}


class NetworkRecon:
    """Runs every passive/light-touch network check against a single target and
    consolidates the results into one dict. Every individual check is best-effort —
    a failure in one check (e.g. WHOIS rate-limited) never blocks the others."""

    def __init__(self, target_url: str, timeout: int = 10):
        self.target_url = target_url
        self.timeout = timeout

        raw = target_url.strip()
        if "://" not in raw:
            raw = f"https://{raw}"
        parsed = urlparse(raw)
        self.domain = parsed.hostname or raw
        self.scheme = parsed.scheme or "https"
        self.base_url = f"{self.scheme}://{self.domain}"

        self.results: dict = {}

    def run_all(self) -> dict:
        """Run every check and return the consolidated results dict."""
        console.print(f"[cyan]  Network recon: {self.domain}[/cyan]")

        dns_result = self._dns_lookup()
        ssl_result = self._ssl_check()
        http_result = self._http_headers()
        security_headers_result = self._security_headers(http_result.get("headers", {}))
        tech_result = self._tech_detection(http_result)
        whois_result = self._whois_lookup()
        ports_result = self._port_scan()

        self.results = {
            "domain": self.domain,
            "dns": dns_result,
            "ssl": ssl_result,
            "http": http_result,
            "security_headers": security_headers_result,
            "tech_detection": tech_result,
            "whois": whois_result,
            "ports": ports_result,
        }

        console.print("[green]  ✓ Network recon complete[/green]")
        return self.results

    # ------------------------------------------------------------------
    # DNS
    # ------------------------------------------------------------------
    def _dns_lookup(self) -> dict:
        result = {"records": {}, "spf": None, "dmarc": None, "dnssec": False}

        resolver = dns.resolver.Resolver()
        resolver.timeout = self.timeout
        resolver.lifetime = self.timeout

        for record_type in DNS_RECORD_TYPES:
            try:
                answers = resolver.resolve(self.domain, record_type)
                result["records"][record_type] = [str(a).strip('"') for a in answers]
            except Exception:
                result["records"][record_type] = []

        # SPF is embedded inside a TXT record
        for txt in result["records"].get("TXT", []):
            if "v=spf1" in txt:
                result["spf"] = txt
                break

        # DMARC lives at a fixed subdomain
        try:
            answers = resolver.resolve(f"_dmarc.{self.domain}", "TXT")
            result["dmarc"] = [str(a).strip('"') for a in answers]
        except Exception:
            result["dmarc"] = None

        # DNSSEC — a resolvable DNSKEY record indicates the zone is signed
        try:
            resolver.resolve(self.domain, "DNSKEY")
            result["dnssec"] = True
        except Exception:
            result["dnssec"] = False

        return result

    # ------------------------------------------------------------------
    # SSL/TLS
    # ------------------------------------------------------------------
    def _ssl_check(self) -> dict:
        result: dict = {"error": None}
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((self.domain, 443), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.domain) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    protocol_version = ssock.version()

            result["subject"] = {k: v for item in cert.get("subject", ()) for k, v in item}
            result["issuer"] = {k: v for item in cert.get("issuer", ()) for k, v in item}
            result["serial"] = cert.get("serialNumber")
            result["not_before"] = cert.get("notBefore")
            result["not_after"] = cert.get("notAfter")
            result["cert_version"] = cert.get("version")
            result["sans"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]

            if cipher:
                result["cipher"] = {"name": cipher[0], "protocol": cipher[1], "bits": cipher[2]}
            result["protocol_version"] = protocol_version
            result["is_old_protocol"] = protocol_version in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")

            not_after = cert.get("notAfter")
            if not_after:
                try:
                    expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc
                    )
                    days_until_expiry = (expiry_dt - datetime.now(timezone.utc)).days
                    result["days_until_expiry"] = days_until_expiry
                    result["expired"] = days_until_expiry < 0
                except ValueError:
                    result["days_until_expiry"] = None
                    result["expired"] = None

        except Exception as e:
            result["error"] = str(e)

        return result

    # ------------------------------------------------------------------
    # HTTP headers, cookies, redirect chain
    # ------------------------------------------------------------------
    def _http_headers(self) -> dict:
        result: dict = {
            "status_code": None,
            "headers": {},
            "redirect_chain": [],
            "cookies": [],
            "html": "",
            "error": None,
        }
        try:
            with httpx.Client(follow_redirects=True, verify=False, timeout=self.timeout) as client:
                response = client.get(self.base_url)

            result["status_code"] = response.status_code
            result["headers"] = {k.lower(): v for k, v in response.headers.items()}
            result["redirect_chain"] = [str(r.url) for r in response.history] + [str(response.url)]
            result["html"] = response.text[:100_000]  # cap size for downstream prompt injection
            result["cookies"] = self._parse_set_cookie_headers(response)

        except Exception as e:
            result["error"] = str(e)

        return result

    def _parse_set_cookie_headers(self, response: httpx.Response) -> list[dict]:
        """Parse raw Set-Cookie headers to recover flags httpx's cookie jar loses."""
        cookies = []
        try:
            raw_cookies = response.headers.get_list("set-cookie")
        except Exception:
            raw_cookies = []

        for raw in raw_cookies:
            parts = [p.strip() for p in raw.split(";")]
            if not parts:
                continue
            name_value = parts[0]
            name, _, value = name_value.partition("=")
            attrs = parts[1:]
            attrs_lower = [a.lower() for a in attrs]

            def _attr_value(prefix: str):
                for a in attrs:
                    if a.lower().startswith(prefix):
                        return a.split("=", 1)[1] if "=" in a else True
                return None

            cookies.append({
                "name": name,
                "secure": "secure" in attrs_lower,
                "httponly": "httponly" in attrs_lower,
                "samesite": _attr_value("samesite"),
                "domain": _attr_value("domain"),
                "path": _attr_value("path"),
            })
        return cookies

    # ------------------------------------------------------------------
    # Security header analysis
    # ------------------------------------------------------------------
    def _security_headers(self, headers: dict) -> dict:
        headers_lower = {k.lower(): v for k, v in headers.items()}
        analyzed: dict = {}

        for key, spec in SECURITY_HEADERS.items():
            value = headers_lower.get(key)
            entry = {
                "name": spec["name"],
                "status": "present" if value else "missing",
                "severity": spec["missing_severity"] if not value else "INFO",
                "value": value,
                "issues": [],
            }

            if value and key == "content-security-policy":
                entry["issues"] = self._analyze_csp(value)
                if entry["issues"]:
                    entry["severity"] = "MEDIUM"

            if value and key == "strict-transport-security":
                entry["issues"] = self._analyze_hsts(value)
                if entry["issues"]:
                    entry["severity"] = "MEDIUM"

            if value and key == "x-content-type-options" and value.strip().lower() != "nosniff":
                entry["issues"].append(f"Value is '{value}', expected exactly 'nosniff'")
                entry["severity"] = "MEDIUM"

            analyzed[key] = entry

        info_leak = {}
        for h in INFO_LEAK_HEADERS:
            if h in headers_lower:
                info_leak[h] = headers_lower[h]

        return {"headers": analyzed, "info_leak": info_leak}

    def _analyze_csp(self, csp_value: str) -> list[str]:
        issues = []
        lowered = csp_value.lower()
        if "unsafe-inline" in lowered:
            issues.append("Contains 'unsafe-inline' — allows inline scripts/styles, weakening XSS protection")
        if "unsafe-eval" in lowered:
            issues.append("Contains 'unsafe-eval' — allows eval()-style code execution")
        if "*" in csp_value:
            issues.append("Contains a wildcard '*' source — overly permissive")
        if "http:" in lowered:
            issues.append("Allows plain 'http:' sources — permits loading mixed/insecure content")
        return issues

    def _analyze_hsts(self, hsts_value: str) -> list[str]:
        issues = []
        max_age = None
        for part in hsts_value.split(";"):
            part = part.strip()
            if part.lower().startswith("max-age"):
                try:
                    max_age = int(part.split("=", 1)[1])
                except (ValueError, IndexError):
                    max_age = None
        if max_age is None:
            issues.append("No max-age directive found")
        elif max_age < 31536000:
            issues.append(f"max-age={max_age} is below the recommended 31536000 (1 year)")
        if "includesubdomains" not in hsts_value.lower():
            issues.append("Missing includeSubDomains directive")
        return issues

    # ------------------------------------------------------------------
    # Technology / CDN / WAF detection
    # ------------------------------------------------------------------
    def _tech_detection(self, http_result: dict) -> list[dict]:
        detected: list[dict] = []
        seen = set()

        def _add(name: str, category: str, source: str):
            key = (name, category)
            if key not in seen:
                seen.add(key)
                detected.append({"name": name, "category": category, "source": source})

        headers = http_result.get("headers", {})

        server = headers.get("server", "")
        if server:
            _add(server, "server", "header:server")

        powered_by = headers.get("x-powered-by", "")
        if powered_by:
            _add(powered_by, "framework", "header:x-powered-by")

        for header_name, product in CDN_WAF_HEADER_MAP.items():
            if header_name in headers:
                _add(product, "cdn/waf", f"header:{header_name}")
        if "cloudflare" in server.lower():
            _add("Cloudflare", "cdn/waf", "header:server")

        for cookie in http_result.get("cookies", []):
            cname = cookie.get("name", "").lower()
            if cname in COOKIE_TECH_MAP:
                _add(COOKIE_TECH_MAP[cname], "framework", f"cookie:{cname}")

        html = http_result.get("html", "") or ""
        if 'name="generator"' in html.lower():
            _add("generator-meta-tag-present", "cms", "html:meta-generator")
        if "__next_data__" in html.lower():
            _add("Next.js", "js-framework", "html:__NEXT_DATA__")
        if "data-v-" in html.lower():
            _add("Vue.js", "js-framework", "html:data-v-*")
        if "ng-version" in html.lower():
            _add("Angular", "js-framework", "html:ng-version")
        if "data-reactroot" in html.lower() or "react" in html.lower() and "_app" in html.lower():
            _add("React", "js-framework", "html:react-signature")
        if "wp-content" in html.lower() or "wp-includes" in html.lower():
            _add("WordPress", "cms", "html:wp-content")

        return detected

    # ------------------------------------------------------------------
    # WHOIS
    # ------------------------------------------------------------------
    def _whois_lookup(self) -> dict:
        result: dict = {"error": None}
        try:
            w = whois_lib.whois(self.domain)
            result["registrar"] = w.registrar
            result["creation_date"] = self._normalize_date(w.creation_date)
            result["expiration_date"] = self._normalize_date(w.expiration_date)
            result["updated_date"] = self._normalize_date(w.updated_date)
            result["name_servers"] = list(w.name_servers) if w.name_servers else []
            result["org"] = w.org
            result["country"] = w.country
            result["dnssec"] = w.dnssec
        except Exception as e:
            result["error"] = str(e)
        return result

    def _normalize_date(self, value) -> str | None:
        """python-whois sometimes returns a list of dates, sometimes a single one."""
        if isinstance(value, list):
            value = value[0] if value else None
        if isinstance(value, datetime):
            return value.isoformat()
        return str(value) if value else None

    # ------------------------------------------------------------------
    # Port scan
    # ------------------------------------------------------------------
    def _port_scan(self) -> dict:
        open_ports = []
        for port, service in COMMON_PORTS.items():
            try:
                sock = socket.create_connection((self.domain, port), timeout=2)
                sock.close()
                open_ports.append({"port": port, "service": service})
            except Exception:
                continue
        return {"open_ports": open_ports, "checked_count": len(COMMON_PORTS)}

    # ------------------------------------------------------------------
    # Summary text for LLM prompt injection
    # ------------------------------------------------------------------
    def to_summary_text(self) -> str:
        r = self.results or {}
        lines = [f"# Network Reconnaissance Summary — {self.domain}", ""]

        dns_r = r.get("dns", {})
        lines.append("## DNS")
        for record_type, values in dns_r.get("records", {}).items():
            if values:
                lines.append(f"- {record_type}: {', '.join(values)}")
        lines.append(f"- SPF: {dns_r.get('spf') or 'not found'}")
        lines.append(f"- DMARC: {'found' if dns_r.get('dmarc') else 'not found'}")
        lines.append(f"- DNSSEC: {'enabled' if dns_r.get('dnssec') else 'disabled'}")
        lines.append("")

        ssl_r = r.get("ssl", {})
        lines.append("## SSL/TLS")
        if ssl_r.get("error"):
            lines.append(f"- Error: {ssl_r['error']}")
        else:
            lines.append(f"- Issuer: {ssl_r.get('issuer')}")
            lines.append(f"- Expires: {ssl_r.get('not_after')} ({ssl_r.get('days_until_expiry')} days remaining)")
            lines.append(f"- Protocol: {ssl_r.get('protocol_version')}")
            lines.append(f"- SANs: {', '.join(ssl_r.get('sans', []))}")
        lines.append("")

        http_r = r.get("http", {})
        lines.append("## HTTP")
        lines.append(f"- Status: {http_r.get('status_code')}")
        lines.append(f"- Redirect chain: {' -> '.join(http_r.get('redirect_chain', []))}")
        lines.append("")

        sec = r.get("security_headers", {})
        lines.append("## Security Headers")
        for key, info in sec.get("headers", {}).items():
            status_line = f"- {info['name']}: {info['status']}"
            if info.get("issues"):
                status_line += f" (issues: {'; '.join(info['issues'])})"
            lines.append(status_line)
        if sec.get("info_leak"):
            lines.append(f"- Information-leaking headers: {sec['info_leak']}")
        lines.append("")

        tech = r.get("tech_detection", [])
        if tech:
            lines.append("## Technology Detected")
            for t in tech:
                lines.append(f"- {t['name']} ({t['category']}, via {t['source']})")
            lines.append("")

        who = r.get("whois", {})
        lines.append("## WHOIS")
        if who.get("error"):
            lines.append(f"- Error: {who['error']}")
        else:
            lines.append(f"- Registrar: {who.get('registrar')}")
            lines.append(f"- Created: {who.get('creation_date')}")
            lines.append(f"- Expires: {who.get('expiration_date')}")
            lines.append(f"- Name servers: {', '.join(who.get('name_servers') or [])}")
        lines.append("")

        ports = r.get("ports", {}).get("open_ports", [])
        lines.append("## Open Ports")
        if ports:
            for p in ports:
                lines.append(f"- {p['port']}/tcp ({p['service']})")
        else:
            lines.append("- None of the commonly-checked ports responded as open")

        return "\n".join(lines)
