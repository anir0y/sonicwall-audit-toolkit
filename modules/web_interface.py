"""
Web Interface Security Auditor for SonicWall appliances.

Checks:
- HTTP security headers
- Information disclosure in responses
- Directory listing / path traversal indicators
- Exposed API endpoints
- HTTP method testing
- Redirect validation
- Error handling information leakage
"""

import re
from modules.base import BaseAuditor


class WebInterfaceAuditor(BaseAuditor):
    """Audit the web management interface security of a SonicWall appliance."""

    def run(self) -> dict:
        self.log("Starting web interface security audit")

        self._check_http_methods()
        self._check_security_headers()
        self._check_information_disclosure()
        self._check_error_handling()
        self._check_directory_listing()
        self._check_api_exposure()
        self._check_http_to_https_redirect()

        return {"module": "web", "issues": self.issues}

    def _check_http_methods(self):
        """Test which HTTP methods are accepted."""
        self.log("Checking HTTP methods...")

        dangerous_methods = ["PUT", "DELETE", "TRACE", "OPTIONS"]
        accepted = []

        for method in dangerous_methods:
            try:
                import requests as req_lib
                resp = req_lib.request(
                    method,
                    f"{self.base_url}/",
                    timeout=self.timeout,
                    verify=False,
                )
                if resp.status_code not in (405, 501):
                    accepted.append((method, resp.status_code))
                    self.log(f"  {method} -> {resp.status_code}")
            except Exception:
                pass

        # TRACE is particularly dangerous (XST attacks)
        trace_enabled = any(m == "TRACE" for m, _ in accepted)
        if trace_enabled:
            self.add_issue(
                title="TRACE method enabled (Cross-Site Tracing risk)",
                severity="MEDIUM",
                description="HTTP TRACE method is enabled, potentially allowing XST attacks to steal credentials.",
                evidence=f"TRACE / returned non-405 status",
                remediation="Disable the TRACE HTTP method on the web server.",
            )

        if accepted:
            non_trace = [(m, c) for m, c in accepted if m != "TRACE"]
            if non_trace:
                methods_str = ", ".join(f"{m}({c})" for m, c in non_trace)
                self.add_issue(
                    title=f"Potentially dangerous HTTP methods accepted: {methods_str}",
                    severity="LOW",
                    description="Non-standard HTTP methods are accepted by the server.",
                    evidence=f"Accepted methods: {methods_str}",
                    remediation="Restrict HTTP methods to GET and POST only on the management interface.",
                )

    def _check_security_headers(self):
        """Comprehensive security header check."""
        self.log("Checking security headers...")

        resp = self.http_get("/")
        if not resp:
            return

        headers = resp.headers
        findings = []

        # Required security headers
        checks = [
            (
                "Strict-Transport-Security",
                "HIGH",
                "HSTS missing — susceptible to protocol downgrade and MITM attacks",
                "Enable HSTS with max-age of at least 1 year (31536000).",
            ),
            (
                "X-Frame-Options",
                "MEDIUM",
                "Clickjacking protection missing — UI can be embedded in hostile iframes",
                "Set X-Frame-Options: DENY or SAMEORIGIN.",
            ),
            (
                "X-Content-Type-Options",
                "LOW",
                "MIME sniffing protection missing",
                "Set X-Content-Type-Options: nosniff.",
            ),
            (
                "Content-Security-Policy",
                "MEDIUM",
                "No Content Security Policy — reduced XSS protection",
                "Implement a restrictive CSP header.",
            ),
            (
                "X-XSS-Protection",
                "LOW",
                "XSS filter header missing (legacy protection)",
                "Set X-XSS-Protection: 1; mode=block (for legacy browser support).",
            ),
            (
                "Referrer-Policy",
                "LOW",
                "No Referrer-Policy — may leak URLs in Referer headers",
                "Set Referrer-Policy: strict-origin-when-cross-origin.",
            ),
            (
                "Permissions-Policy",
                "LOW",
                "No Permissions-Policy header to restrict browser features",
                "Implement Permissions-Policy to disable unnecessary browser features.",
            ),
        ]

        for header_name, severity, description, remediation in checks:
            if header_name not in headers:
                self.add_issue(
                    title=f"Missing header: {header_name}",
                    severity=severity,
                    description=description,
                    remediation=remediation,
                )

        # Check for problematic headers
        if "X-Powered-By" in headers:
            self.add_issue(
                title=f"X-Powered-By header discloses technology: {headers['X-Powered-By']}",
                severity="LOW",
                description="Technology stack disclosure aids attacker reconnaissance.",
                evidence=f"X-Powered-By: {headers['X-Powered-By']}",
                remediation="Remove the X-Powered-By header.",
            )

    def _check_information_disclosure(self):
        """Check for information leakage in responses."""
        self.log("Checking information disclosure...")

        resp = self.http_get("/")
        if not resp or not resp.text:
            return

        body = resp.text

        # Check for version strings
        version_patterns = [
            (r"SonicOS\s+[\d\.]+", "SonicOS version"),
            (r"SonicWall\s+\w+\s+[\d\.]+", "SonicWall product version"),
            (r"firmware[\s:]+[\d\.]+", "Firmware version"),
            (r"Apache/[\d\.]+", "Apache version"),
            (r"nginx/[\d\.]+", "Nginx version"),
            (r"PHP/[\d\.]+", "PHP version"),
            (r"OpenSSL/[\d\.]+\w*", "OpenSSL version"),
        ]

        for pattern, label in version_patterns:
            matches = re.findall(pattern, body, re.IGNORECASE)
            if matches:
                self.add_issue(
                    title=f"Version disclosure: {label}",
                    severity="LOW",
                    description=f"{label} string found in page source: {matches[0]}",
                    evidence=f"Pattern '{pattern}' matched: {matches[0]}",
                    remediation="Remove version information from public-facing responses.",
                )

        # Check for HTML comments with sensitive info
        comments = re.findall(r"<!--(.*?)-->", body, re.DOTALL)
        sensitive_comment_keywords = ["password", "todo", "fixme", "hack", "bug", "secret", "key", "token", "debug"]
        for comment in comments:
            cl = comment.lower()
            for kw in sensitive_comment_keywords:
                if kw in cl:
                    # Truncate for display
                    snippet = comment.strip()[:100]
                    self.add_issue(
                        title=f"Sensitive HTML comment found (contains '{kw}')",
                        severity="LOW",
                        description="HTML comments may leak internal information to attackers.",
                        evidence=f"Comment snippet: <!-- {snippet} -->",
                        remediation="Remove developer comments from production pages.",
                    )
                    break

        # Check for internal IP addresses
        internal_ips = re.findall(
            r"(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})",
            body,
        )
        if internal_ips:
            unique_ips = list(set(internal_ips))
            self.add_issue(
                title=f"Internal IP addresses disclosed: {len(unique_ips)} found",
                severity="LOW",
                description="Internal/private IP addresses found in page source.",
                evidence=f"IPs found: {unique_ips[:5]}",
                remediation="Remove internal IP references from public responses.",
            )

    def _check_error_handling(self):
        """Check error page information disclosure."""
        self.log("Checking error handling...")

        # Request non-existent paths to trigger error pages
        error_paths = [
            "/nonexistent_page_12345",
            "/..%2f..%2fetc%2fpasswd",
            "/<script>alert(1)</script>",
            "/api/v1/nonexistent",
        ]

        for path in error_paths:
            resp = self.http_get(path)
            if not resp or not resp.text:
                continue

            body = resp.text.lower()

            # Check for stack traces
            stack_trace_indicators = [
                "traceback", "stack trace", "exception", "at line",
                "syntax error", "fatal error", "java.lang", "system.exception",
            ]
            for indicator in stack_trace_indicators:
                if indicator in body:
                    self.add_issue(
                        title=f"Error page reveals technical details ({indicator})",
                        severity="MEDIUM",
                        description=f"Error response for {path} contains '{indicator}', leaking implementation details.",
                        evidence=f"Path: {path}, Status: {resp.status_code}, Contains: '{indicator}'",
                        remediation="Implement custom error pages that do not reveal technical details.",
                    )
                    break

            # Check if our injected path is reflected (potential XSS)
            if "<script>" in path and "<script>" in resp.text:
                self.add_issue(
                    title="Potential reflected XSS in error page",
                    severity="HIGH",
                    description=f"Input from URL path is reflected unescaped in the error response.",
                    evidence=f"Path '{path}' content reflected in response body",
                    remediation="HTML-encode all user input in error responses.",
                )

    def _check_directory_listing(self):
        """Check for directory listing on common paths."""
        self.log("Checking directory listing...")

        dirs_to_check = [
            "/images/",
            "/css/",
            "/js/",
            "/scripts/",
            "/cgi-bin/",
            "/backup/",
            "/logs/",
            "/tmp/",
            "/config/",
        ]

        for dir_path in dirs_to_check:
            resp = self.http_get(dir_path)
            if not resp or resp.status_code != 200 or not resp.text:
                continue

            body = resp.text.lower()
            listing_indicators = ["index of", "directory listing", "parent directory", "<pre>"]
            if any(ind in body for ind in listing_indicators):
                self.add_issue(
                    title=f"Directory listing enabled: {dir_path}",
                    severity="MEDIUM",
                    description=f"Directory listing is enabled at {dir_path}, exposing file structure.",
                    evidence=f"GET {dir_path} -> 200 with directory listing indicators",
                    remediation="Disable directory listing on the web server.",
                )

    def _check_api_exposure(self):
        """Check for exposed API endpoints."""
        self.log("Checking API exposure...")

        api_paths = [
            ("/api/sonicos/version", "SonicOS version API"),
            ("/api/sonicos/tsc", "TSC API"),
            ("/api/sonicos/reporting", "Reporting API"),
            ("/api/sonicos/users", "Users API"),
            ("/api/sonicos/zones", "Zones API"),
            ("/api/sonicos/interfaces", "Interfaces API"),
            ("/api/sonicos/access-rules", "Access rules API"),
            ("/api/sonicos/nat-policies", "NAT policies API"),
            ("/api/sonicos/vpn", "VPN API"),
            ("/api/v1/system/status", "System status API"),
            ("/api/v1/config", "Configuration API"),
            ("/swagger.json", "Swagger/OpenAPI spec"),
            ("/api-docs", "API documentation"),
        ]

        exposed = []
        for path, description in api_paths:
            resp = self.http_get(path, allow_redirects=False)
            if resp and resp.status_code in (200, 401, 403):
                exposed.append((path, resp.status_code, description))

        if exposed:
            accessible = [(p, c, d) for p, c, d in exposed if c == 200]
            auth_required = [(p, c, d) for p, c, d in exposed if c in (401, 403)]

            if accessible:
                evidence = "\n".join(f"{p} -> {c} ({d})" for p, c, d in accessible)
                self.add_issue(
                    title=f"Unauthenticated API endpoints exposed: {len(accessible)}",
                    severity="HIGH",
                    description="API endpoints are accessible without authentication.",
                    evidence=evidence,
                    remediation="Require authentication for all API endpoints. Restrict API access to trusted networks.",
                )

            if auth_required:
                evidence = "\n".join(f"{p} -> {c} ({d})" for p, c, d in auth_required)
                self.add_issue(
                    title=f"API endpoints present (auth required): {len(auth_required)}",
                    severity="INFO",
                    description="API endpoints exist and require authentication (properly protected).",
                    evidence=evidence,
                )

    def _check_http_to_https_redirect(self):
        """Check if HTTP requests are properly redirected to HTTPS."""
        self.log("Checking HTTP to HTTPS redirect...")

        # Try HTTP (non-SSL) connection
        try:
            import requests as req_lib
            http_url = f"http://{self.target}:{self.port}/"
            # Also try standard HTTP port
            for url in [http_url, f"http://{self.target}/"]:
                try:
                    resp = req_lib.get(
                        url,
                        timeout=self.timeout,
                        verify=False,
                        allow_redirects=False,
                    )
                    if resp.status_code in (301, 302):
                        location = resp.headers.get("Location", "")
                        if location.startswith("https://"):
                            self.log(f"HTTP -> HTTPS redirect OK: {location}")
                        else:
                            self.add_issue(
                                title="HTTP does not redirect to HTTPS",
                                severity="MEDIUM",
                                description=f"HTTP request redirects to {location} instead of HTTPS.",
                                evidence=f"GET {url} -> {resp.status_code} Location: {location}",
                                remediation="Configure HTTP to redirect to HTTPS.",
                            )
                    elif resp.status_code == 200:
                        self.add_issue(
                            title="HTTP serves content without HTTPS redirect",
                            severity="HIGH",
                            description="Management interface is accessible over unencrypted HTTP.",
                            evidence=f"GET {url} -> 200",
                            remediation="Disable HTTP access or redirect all HTTP to HTTPS.",
                        )
                    break
                except (req_lib.exceptions.ConnectionError, req_lib.exceptions.Timeout):
                    continue
        except Exception:
            self.log("Could not test HTTP redirect")
