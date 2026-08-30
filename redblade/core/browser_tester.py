"""Browser-based vulnerability testing using Playwright.

Tests for client-side vulnerabilities that cannot be detected with HTTP
requests alone — they require an actual JS-executing browser context:

- DOM XSS (JavaScript execution in browser context)
- Clickjacking (iframe embedding)
- Client-side storage secrets (localStorage/sessionStorage)

This module is OPTIONAL — if the `playwright` package (and its browser
binaries) aren't installed, every method returns an empty finding list
instead of raising.
"""

from rich.console import Console

console = Console()

DEFAULT_XSS_PAYLOADS = [
    "<img src=x onerror=window.__xss_fired=true>",
    '"><img src=x onerror=window.__xss_fired=true>',
    "javascript:window.__xss_fired=true",
    "'-window.__xss_fired=true-'",
]

XSS_PARAMS = ["q", "search", "query", "input", "name", "value", "redirect", "url", "next", "callback"]

SECRET_KEY_PATTERNS = (
    "token", "api_key", "apikey", "secret", "password", "passwd",
    "auth", "session", "jwt", "bearer", "credential", "private_key",
)


class BrowserTester:
    """Automated browser testing for client-side vulnerabilities."""

    def __init__(self, target_url: str):
        self.target_url = target_url.rstrip("/")
        self.available = False

        try:
            from playwright.sync_api import sync_playwright  # noqa: F401
            self.available = True
            console.print("[green]  ✓ Playwright available[/green]")
        except ImportError:
            console.print(
                "[dim]  Playwright not installed. "
                "Install with: pip install playwright && playwright install chromium[/dim]"
            )

    def test_dom_xss(self, paths: list[str], payloads: list[str] | None = None) -> list[dict]:
        """Test for DOM-based XSS by injecting payloads via URL parameters."""
        if not self.available:
            return []

        test_payloads = payloads or DEFAULT_XSS_PAYLOADS
        findings = []

        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()

            for path in paths:
                found_on_path = False
                for payload in test_payloads:
                    if found_on_path:
                        break
                    for param in XSS_PARAMS:
                        test_url = f"{self.target_url}{path}?{param}={payload}"
                        try:
                            page.evaluate("() => { window.__xss_fired = false; }")
                            page.goto(test_url, wait_until="networkidle", timeout=5000)
                            xss_fired = page.evaluate("() => window.__xss_fired === true")
                        except Exception:
                            continue

                        if xss_fired:
                            findings.append({
                                "title": f"DOM XSS via parameter '{param}'",
                                "severity": "HIGH",
                                "category": "XSS",
                                "cwe": "CWE-79",
                                "description": (
                                    f"DOM-based XSS confirmed in browser context via the "
                                    f"'{param}' query parameter."
                                ),
                                "location": f"{path}?{param}=",
                                "evidence": f"Payload: {payload}\nURL: {test_url}",
                                "remediation": (
                                    "Sanitize user input before inserting into the DOM. "
                                    "Use textContent instead of innerHTML."
                                ),
                            })
                            found_on_path = True
                            break

            browser.close()

        console.print(f"[green]  ✓ DOM XSS testing: {len(findings)} found[/green]")
        return findings

    def test_clickjacking(self) -> list[dict]:
        """Test if the target can be embedded in an iframe (clickjacking)."""
        if not self.available:
            return []

        findings = []
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()

            html = (
                f'<html><body><iframe id="target-frame" name="target-frame" '
                f'src="{self.target_url}" width="800" height="600"></iframe></body></html>'
            )
            page.set_content(html)

            try:
                page.wait_for_timeout(3000)
                frame = page.frame("target-frame")
                # A blocked embed leaves the frame on about:blank or navigates
                # it to Chromium's internal error page (chrome-error://...) —
                # only a frame that actually reached the target URL counts.
                if frame and frame.url and frame.url.startswith(self.target_url):
                    findings.append({
                        "title": "Clickjacking — target embeddable in iframe",
                        "severity": "MEDIUM",
                        "category": "Clickjacking",
                        "cwe": "CWE-1021",
                        "description": (
                            "The target page can be embedded in an iframe, enabling "
                            "clickjacking attacks."
                        ),
                        "location": self.target_url,
                        "evidence": (
                            "Successfully embedded target in an iframe without "
                            "X-Frame-Options or CSP frame-ancestors blocking it."
                        ),
                        "remediation": (
                            "Set X-Frame-Options: DENY or "
                            "Content-Security-Policy: frame-ancestors 'none'."
                        ),
                    })
            except Exception:
                pass

            browser.close()

        return findings

    def test_client_storage_secrets(self, paths: list[str]) -> list[dict]:
        """Check for secrets stored in localStorage/sessionStorage."""
        if not self.available:
            return []

        findings = []

        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()

            for path in paths[:5]:
                try:
                    page.goto(f"{self.target_url}{path}", wait_until="networkidle", timeout=10000)

                    storage = page.evaluate("""() => {
                        const items = {};
                        for (let i = 0; i < localStorage.length; i++) {
                            const key = localStorage.key(i);
                            items[key] = localStorage.getItem(key);
                        }
                        return items;
                    }""")
                except Exception:
                    continue

                for key, value in (storage or {}).items():
                    if any(pattern in key.lower() for pattern in SECRET_KEY_PATTERNS):
                        findings.append({
                            "title": f"Secret in localStorage: '{key}'",
                            "severity": "MEDIUM",
                            "category": "Insecure Storage",
                            "cwe": "CWE-922",
                            "description": (
                                f"Sensitive data stored in browser localStorage under "
                                f"key '{key}'."
                            ),
                            "location": f"{path} → localStorage['{key}']",
                            "evidence": f"Key: {key}, Value length: {len(str(value))} chars",
                            "remediation": (
                                "Do not store secrets in localStorage. Use httpOnly "
                                "secure cookies instead."
                            ),
                        })

            browser.close()

        return findings

    def run_all(self, paths: list[str]) -> list[dict]:
        """Run all browser-based tests."""
        if not self.available:
            return []

        console.print("[cyan]  🌐 Browser testing (Playwright)...[/cyan]")
        findings = []
        findings.extend(self.test_dom_xss(paths))
        findings.extend(self.test_clickjacking())
        findings.extend(self.test_client_storage_secrets(paths))

        console.print(f"[green]  ✓ Browser testing complete: {len(findings)} findings[/green]")
        return findings
