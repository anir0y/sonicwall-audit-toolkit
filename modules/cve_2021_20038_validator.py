"""
CVE-2021-20038 — Stack-based Buffer Overflow Validator
======================================================

Severity: CRITICAL (CVSS 9.8)
Affected: SonicWall SMA 100 Series — firmware prior to 10.2.1.3-27sv

Background:
-----------
A stack-based buffer overflow exists in the SMA 100 Series appliances due to
improper bounds checking in the web interface's handling of HTTP request
components. The vulnerability is in how the Apache mod_cgi handler processes
environment variables derived from user-supplied input (specifically, long
query strings and HTTP headers passed to CGI scripts).

When a CGI endpoint receives input exceeding the fixed-size stack buffer,
it overflows into adjacent stack memory. On unpatched firmware, this can
be exploited for remote code execution without authentication.

Detection Strategy (non-destructive):
--------------------------------------
1. Confirm SMA 100 CGI endpoints are present
2. Test boundary-length responses — send progressively longer (but
   sub-overflow) query parameters and observe behavioral changes
3. Analyze error handling differences between normal and boundary inputs
4. Check for WAF/IPS signatures that indicate awareness of this CVE
5. Does NOT send overflow-length payloads or shellcode

Safety:
-------
- Maximum test string length is 2000 bytes (well below the ~4096 overflow
  threshold, providing a safety margin)
- All payloads are printable ASCII — no shellcode, no NOP sleds
- The goal is to detect differential behavior, not trigger a crash

Verdict: CONFIRMED / LIKELY VULNERABLE / NOT VULNERABLE / INCONCLUSIVE
"""

import time
import re
from modules.base import BaseAuditor


# CGI endpoints known to be affected
VULNERABLE_CGI_PATHS = [
    "/cgi-bin/sslvpnclient",
    "/cgi-bin/portal",
    "/cgi-bin/welcome",
    "/cgi-bin/editBookmark",
    "/cgi-bin/diagnostics",
]

# Safe test lengths (well below overflow threshold)
# Actual overflow occurs at ~4096+ bytes; we stay at 2000 max
TEST_LENGTHS = [10, 100, 500, 1000, 1500, 2000]

# Maximum safe length — hard ceiling
MAX_SAFE_LENGTH = 2000


class CVE202120038Validator(BaseAuditor):
    """
    Validate whether CVE-2021-20038 (stack buffer overflow) affects the target.

    All checks are non-destructive. No overflow-length payloads are sent.
    Maximum test input is 2000 bytes (safe margin below 4096 threshold).
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.evidence = []
        self.verdict = "INCONCLUSIVE"
        self.confidence = 0
        self.accessible_cgis = []

    def run(self) -> dict:
        print("    [*] CVE-2021-20038: Stack Buffer Overflow Validator")
        print("    [*] Strategy: Boundary-length analysis of CGI handlers")
        print(f"    [*] Safety: Max test length = {MAX_SAFE_LENGTH} bytes (overflow @ ~4096)")
        print()

        # Phase 1: Discover accessible CGI endpoints
        self._phase1_cgi_discovery()
        if not self.accessible_cgis:
            self.verdict = "NOT VULNERABLE"
            self._add_evidence("No vulnerable CGI endpoints accessible — CVE not applicable")
            return self._build_result()

        # Phase 2: Query string length analysis
        self._phase2_query_length_analysis()

        # Phase 3: Header length analysis
        self._phase3_header_length_analysis()

        # Phase 4: Error handling analysis
        self._phase4_error_analysis()

        # Phase 5: WAF/IPS detection
        self._phase5_waf_detection()

        # Compute final verdict
        self._compute_verdict()

        return self._build_result()

    # ─── Phase 1: CGI Discovery ─────────────────────────────────────────

    def _phase1_cgi_discovery(self):
        """Discover which vulnerable CGI endpoints are accessible."""
        print("    ── Phase 1: CGI Endpoint Discovery")

        for path in VULNERABLE_CGI_PATHS:
            resp = self.http_get(path, allow_redirects=False)
            if resp is not None and resp.status_code in (200, 301, 302, 401, 403, 500):
                self.accessible_cgis.append((path, resp.status_code))
                print(f"       [+] {path} → {resp.status_code}")
            else:
                status = resp.status_code if resp else "unreachable"
                print(f"       [-] {path} → {status}")

        if self.accessible_cgis:
            paths_str = ", ".join(f"{p}({c})" for p, c in self.accessible_cgis)
            self._add_evidence(f"Accessible CGI endpoints: {paths_str}")
            self.confidence += 15
        else:
            print("       [-] No CGI endpoints accessible")

    # ─── Phase 2: Query String Length Analysis ──────────────────────────

    def _phase2_query_length_analysis(self):
        """
        Send progressively longer query strings and observe response behavior.

        Vulnerable firmware passes query strings to CGI via environment variables
        with insufficient bounds checking. Even sub-overflow lengths may trigger
        different behavior as the buffer fills:
        - Status code changes
        - Response time increases (stack reallocation)
        - Different error messages
        - Connection resets near the boundary
        """
        print("    ── Phase 2: Query String Length Analysis")

        target_cgi = self.accessible_cgis[0][0]  # Use first accessible endpoint
        print(f"       Target: {target_cgi}")

        # Baseline
        baseline = self._timed_request(target_cgi, "")
        if baseline is None:
            print("       [-] Cannot reach endpoint for baseline")
            return

        print(f"       Baseline: status={baseline['status']}, "
              f"length={baseline['body_length']}b, "
              f"time={baseline['elapsed_ms']:.0f}ms")

        results = [("baseline", 0, baseline)]

        for length in TEST_LENGTHS:
            # Use printable ASCII 'A' characters — clearly not shellcode
            query = "x=" + ("A" * length)
            result = self._timed_request(f"{target_cgi}?{query}", "")

            if result is None:
                self._add_evidence(
                    f"Connection failed/reset with {length}-byte query to {target_cgi} "
                    f"— possible buffer boundary reached"
                )
                self.confidence += 20
                results.append((f"query_{length}", length, None))
                print(f"       {length:5d} bytes: CONNECTION FAILED/RESET")
                continue

            results.append((f"query_{length}", length, result))
            print(f"       {length:5d} bytes: status={result['status']}, "
                  f"length={result['body_length']}b, "
                  f"time={result['elapsed_ms']:.0f}ms")

        self._analyze_length_results(results, "query string")

    # ─── Phase 3: Header Length Analysis ────────────────────────────────

    def _phase3_header_length_analysis(self):
        """
        Test with long HTTP headers — another vector for the same overflow.

        The mod_cgi handler converts HTTP headers to environment variables
        (e.g., HTTP_USER_AGENT → HTTP_USER_AGENT env var). Long header values
        can overflow the same stack buffer.
        """
        print("    ── Phase 3: HTTP Header Length Analysis")

        target_cgi = self.accessible_cgis[0][0]

        # Test with progressively longer User-Agent headers
        baseline = self._timed_request(target_cgi, "", extra_headers={})
        if baseline is None:
            return

        print(f"       Baseline: status={baseline['status']}, "
              f"time={baseline['elapsed_ms']:.0f}ms")

        results = [("baseline", 0, baseline)]

        for length in TEST_LENGTHS:
            long_ua = "Mozilla/5.0 " + ("B" * length)
            result = self._timed_request(
                target_cgi, "",
                extra_headers={"User-Agent": long_ua}
            )

            if result is None:
                self._add_evidence(
                    f"Connection failed with {length}-byte User-Agent header "
                    f"— header-to-env-var buffer boundary may be reached"
                )
                self.confidence += 15
                results.append((f"header_{length}", length, None))
                print(f"       UA {length:5d} bytes: CONNECTION FAILED/RESET")
                continue

            results.append((f"header_{length}", length, result))
            print(f"       UA {length:5d} bytes: status={result['status']}, "
                  f"time={result['elapsed_ms']:.0f}ms")

        self._analyze_length_results(results, "header")

    # ─── Phase 4: Error Analysis ────────────────────────────────────────

    def _phase4_error_analysis(self):
        """
        Analyze error responses for information about the CGI environment.

        Vulnerable versions may return Apache/CGI error details that reveal:
        - mod_cgi is in use (vs. mod_cgid or other handlers)
        - Environment variable handling details
        - Stack trace fragments on near-boundary inputs
        """
        print("    ── Phase 4: Error Response Analysis")

        for path, _ in self.accessible_cgis:
            # Send a request designed to trigger an error response
            resp = self.http_get(
                f"{path}?{'C' * 500}=1",
                allow_redirects=False,
            )
            if resp is None or not resp.text:
                continue

            body = resp.text

            # Check for mod_cgi indicators
            cgi_indicators = [
                (r"mod_cgi", "mod_cgi module identifier"),
                (r"CGI\s*Error", "CGI error message"),
                (r"SCRIPT_NAME", "CGI environment variable leak"),
                (r"QUERY_STRING", "Query string env var in error"),
                (r"SERVER_SOFTWARE.*Apache", "Apache server in CGI error"),
                (r"core dump", "Core dump reference"),
                (r"Segmentation", "Segfault reference"),
                (r"stack", "Stack reference in error"),
                (r"buffer", "Buffer reference in error"),
            ]

            for pattern, description in cgi_indicators:
                if re.search(pattern, body, re.IGNORECASE):
                    self._add_evidence(
                        f"Error response from {path} contains '{description}' — "
                        f"confirms CGI handler processes user input"
                    )
                    self.confidence += 10
                    print(f"       [+] {path}: {description}")
                    break
            else:
                # Check for generic error handling
                if resp.status_code == 500:
                    self._add_evidence(
                        f"Internal Server Error (500) on {path} with padded input — "
                        f"CGI handler may be failing on boundary input"
                    )
                    self.confidence += 5
                    print(f"       [~] {path}: HTTP 500 on padded input")
                else:
                    print(f"       [-] {path}: status={resp.status_code}, no error indicators")

    # ─── Phase 5: WAF/IPS Detection ─────────────────────────────────────

    def _phase5_waf_detection(self):
        """
        Check if a WAF or IPS is filtering requests to vulnerable endpoints.

        If a WAF blocks long inputs to CGI paths, the device may still be
        vulnerable but protected by a compensating control.
        """
        print("    ── Phase 5: WAF/IPS Detection")

        target_cgi = self.accessible_cgis[0][0]

        # Send a request with patterns commonly flagged by WAF/IPS rules for this CVE
        waf_test_queries = [
            ("normal", "page=1&view=default"),
            ("long_param", f"x={'D' * 1500}"),
            ("many_params", "&".join(f"p{i}={'E' * 50}" for i in range(30))),
        ]

        waf_detected = False
        for label, query in waf_test_queries:
            resp = self.http_get(
                f"{target_cgi}?{query}",
                allow_redirects=False,
            )
            if resp is None:
                print(f"       {label:15s}: no response (possibly blocked)")
                continue

            status = resp.status_code
            body = resp.text.lower() if resp.text else ""

            # WAF indicators
            waf_keywords = ["blocked", "forbidden", "security", "waf", "firewall",
                           "access denied", "request rejected", "406", "429"]
            is_blocked = any(kw in body for kw in waf_keywords) or status in (403, 406, 429)

            if is_blocked and label != "normal":
                waf_detected = True
                print(f"       {label:15s}: BLOCKED (status={status})")
            else:
                print(f"       {label:15s}: status={status} ({len(body)}b)")

        if waf_detected:
            self._add_evidence(
                "WAF/IPS appears to be filtering large inputs to CGI endpoints — "
                "compensating control detected, but underlying vulnerability may still exist"
            )
            # WAF presence doesn't reduce confidence — the vuln is still there
            print("       [!] WAF/IPS detected as compensating control")
        else:
            self._add_evidence(
                "No WAF/IPS filtering detected — large inputs reach CGI handlers unmodified"
            )
            self.confidence += 5

    # ─── Utility Methods ────────────────────────────────────────────────

    def _timed_request(self, path: str, query: str, extra_headers: dict = None) -> dict | None:
        """Make a timed HTTP request and return metrics."""
        url_path = f"{path}?{query}" if query else path
        headers = extra_headers or {}

        start = time.time()
        resp = self.http_get(url_path, allow_redirects=False, headers=headers)
        elapsed = time.time() - start

        if resp is None:
            return None

        return {
            "status": resp.status_code,
            "body_length": len(resp.text) if resp.text else 0,
            "elapsed_ms": elapsed * 1000,
            "headers": dict(resp.headers),
        }

    def _analyze_length_results(self, results: list, input_type: str):
        """
        Analyze results from progressive length testing.

        Look for:
        - Status code transitions (e.g., 302→500 as buffer fills)
        - Non-linear timing increases (reallocation/copying overhead)
        - Connection drops at specific lengths
        - Response body size changes
        """
        valid_results = [(label, length, r) for label, length, r in results if r is not None]
        failed_results = [(label, length) for label, length, r in results if r is None and length > 0]

        if len(valid_results) < 2:
            return

        # Check for status code transitions
        statuses = [(length, r["status"]) for _, length, r in valid_results]
        unique_statuses = set(s for _, s in statuses)
        if len(unique_statuses) > 1:
            transitions = []
            prev_status = statuses[0][1]
            for length, status in statuses[1:]:
                if status != prev_status:
                    transitions.append(f"{prev_status}→{status} at {length}b")
                    prev_status = status
            if transitions:
                self._add_evidence(
                    f"Status code transitions with increasing {input_type} length: "
                    f"{', '.join(transitions)} — buffer boundary behavior"
                )
                self.confidence += 15

        # Check for timing anomalies
        timings = [(length, r["elapsed_ms"]) for _, length, r in valid_results if length > 0]
        if len(timings) >= 3:
            baseline_time = valid_results[0][2]["elapsed_ms"]
            slow_responses = [(l, t) for l, t in timings if t > baseline_time * 2]
            if slow_responses:
                self._add_evidence(
                    f"Response time anomaly with large {input_type}: "
                    f"{', '.join(f'{l}b={t:.0f}ms' for l, t in slow_responses)} "
                    f"vs baseline={baseline_time:.0f}ms — possible buffer reallocation"
                )
                self.confidence += 10

        # Check for connection drops
        if failed_results:
            drop_lengths = [length for _, length in failed_results]
            self._add_evidence(
                f"Connections dropped at {input_type} lengths: {drop_lengths} — "
                f"CGI handler may be crashing on boundary-length input"
            )
            self.confidence += 25

    # ─── Verdict ────────────────────────────────────────────────────────

    def _compute_verdict(self):
        """Determine final vulnerability verdict."""
        if self.confidence >= 55:
            self.verdict = "CONFIRMED"
        elif self.confidence >= 35:
            self.verdict = "LIKELY VULNERABLE"
        elif self.confidence >= 20:
            self.verdict = "POSSIBLY VULNERABLE"
        elif self.confidence <= 0:
            self.verdict = "LIKELY PATCHED"
        else:
            self.verdict = "INCONCLUSIVE"

    def _add_evidence(self, text: str):
        self.evidence.append(text)

    def _build_result(self) -> dict:
        print()
        print(f"    ┌─────────────────────────────────────────────────")
        print(f"    │ CVE-2021-20038 VERDICT: {self.verdict}")
        print(f"    │ Confidence: {max(0, self.confidence)}%")
        print(f"    │ Evidence items: {len(self.evidence)}")
        print(f"    └─────────────────────────────────────────────────")

        issues = []
        if self.verdict in ("CONFIRMED", "LIKELY VULNERABLE"):
            issues.append({
                "title": f"CVE-2021-20038: Stack Buffer Overflow (RCE) — {self.verdict}",
                "severity": "CRITICAL",
                "description": (
                    "The SMA 100 CGI handlers exhibit behavioral patterns consistent with "
                    "CVE-2021-20038. Progressively longer inputs to CGI endpoints produce "
                    "differential responses indicating insufficient bounds checking on "
                    "stack buffers used for environment variable storage.\n\n"
                    "An attacker can exploit this to achieve unauthenticated remote code "
                    f"execution.\n\nConfidence: {max(0, self.confidence)}%"
                ),
                "evidence": "\n".join(f"• {e}" for e in self.evidence),
                "remediation": (
                    "1. Update SMA 100 firmware to 10.2.1.3-27sv or later IMMEDIATELY\n"
                    "2. If patching is delayed, restrict management/SSLVPN access via ACL\n"
                    "3. Enable WAF/IPS rules for CVE-2021-20038 as compensating control\n"
                    "4. Monitor for exploitation: check for crashes, unexpected reboots, "
                    "anomalous outbound connections\n"
                    "5. Review access logs for unusually long query strings or headers"
                ),
                "cve": "CVE-2021-20038",
                "cvss": 9.8,
            })
        elif self.verdict == "POSSIBLY VULNERABLE":
            issues.append({
                "title": f"CVE-2021-20038: Stack Buffer Overflow — {self.verdict}",
                "severity": "HIGH",
                "description": (
                    "Some behavioral indicators of CVE-2021-20038 were detected. "
                    "Manual firmware version verification is required.\n\n"
                    f"Confidence: {max(0, self.confidence)}%"
                ),
                "evidence": "\n".join(f"• {e}" for e in self.evidence),
                "remediation": (
                    "1. Verify SMA firmware version from admin console\n"
                    "2. If prior to 10.2.1.3-27sv, update immediately\n"
                    "3. Enable IPS signatures for CVE-2021-20038"
                ),
                "cve": "CVE-2021-20038",
                "cvss": 9.8,
            })
        else:
            issues.append({
                "title": f"CVE-2021-20038: Stack Buffer Overflow — {self.verdict}",
                "severity": "INFO",
                "description": (
                    f"Validation result: {self.verdict}. "
                    f"Confidence: {max(0, self.confidence)}%\n"
                    "Manual firmware verification recommended."
                ),
                "evidence": "\n".join(f"• {e}" for e in self.evidence),
                "remediation": "Verify firmware version from admin console.",
                "cve": "CVE-2021-20038",
                "cvss": 9.8,
            })

        return {
            "module": "cve_2021_20038_validator",
            "cve": "CVE-2021-20038",
            "verdict": self.verdict,
            "confidence": max(0, self.confidence),
            "evidence": self.evidence,
            "accessible_cgis": self.accessible_cgis,
            "issues": issues,
        }
