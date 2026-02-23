"""
CVE-2024-53704 — SSLVPN Authentication Bypass Validator
========================================================

Severity: CRITICAL (CVSS 9.8)
Affected: SonicOS SSLVPN — versions prior to 7.1.3-7015 / 8.0.0-8037

Background:
-----------
The SSLVPN authentication mechanism in vulnerable SonicOS versions improperly
validates session cookies. A specially crafted base64-encoded session token
can bypass authentication entirely, granting unauthenticated access to the
SSLVPN portal and internal resources.

The flaw is in how the appliance deserializes and validates the `swap` cookie
used for SSLVPN session management. Vulnerable firmware accepts a malformed
session token without proper cryptographic verification.

Detection Strategy (non-destructive):
--------------------------------------
1. Fingerprint the SSLVPN authentication endpoints
2. Test session cookie handling behavior — vulnerable versions exhibit
   specific response patterns when receiving malformed session tokens
3. Check for the presence of vulnerable code paths via differential
   response analysis (timing, headers, status codes, body content)
4. Does NOT perform actual authentication bypass

Verdict: CONFIRMED / LIKELY VULNERABLE / NOT VULNERABLE / INCONCLUSIVE
"""

import base64
import time
import re
from typing import Optional
from modules.base import BaseAuditor


# SSLVPN paths associated with the vulnerability
SSLVPN_AUTH_PATHS = [
    "/auth.html",
    "/auth1.html",
]

SSLVPN_SESSION_PATHS = [
    "/virtual-office/",
    "/cgi-bin/welcome",
    "/cgi-bin/portal",
    "/cgi-bin/sslvpnclient",
]

# The vulnerable handler checks the "swap" cookie
COOKIE_NAME = "swap"


class CVE202453704Validator(BaseAuditor):
    """
    Validate whether CVE-2024-53704 (SSLVPN auth bypass) affects the target.

    All checks are non-destructive. No actual authentication bypass is attempted.
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.evidence = []
        self.verdict = "INCONCLUSIVE"
        self.confidence = 0  # 0-100

    def run(self) -> dict:
        print("    [*] CVE-2024-53704: SSLVPN Authentication Bypass Validator")
        print("    [*] Strategy: Behavioral analysis of session handling")
        print()

        # Phase 1: Confirm SSLVPN is present and accessible
        sslvpn_present = self._phase1_sslvpn_presence()
        if not sslvpn_present:
            self.verdict = "NOT VULNERABLE"
            self._add_evidence("SSLVPN interface not detected — CVE not applicable")
            return self._build_result()

        # Phase 2: Analyze session cookie handling behavior
        self._phase2_cookie_handling()

        # Phase 3: Differential response analysis
        self._phase3_differential_analysis()

        # Phase 4: Check for patched behavior indicators
        self._phase4_patch_indicators()

        # Compute final verdict
        self._compute_verdict()

        return self._build_result()

    # ─── Phase 1: SSLVPN Presence ───────────────────────────────────────

    def _phase1_sslvpn_presence(self) -> bool:
        """Confirm the SSLVPN interface is present and accessible."""
        print("    ── Phase 1: SSLVPN Presence Check")

        found_paths = []
        for path in SSLVPN_AUTH_PATHS:
            resp = self.http_get(path, allow_redirects=False)
            if resp is not None and resp.status_code in (200, 301, 302):
                found_paths.append((path, resp.status_code))
                print(f"       [+] {path} → {resp.status_code}")

        if found_paths:
            self._add_evidence(
                f"SSLVPN login interface accessible: "
                f"{', '.join(f'{p}({c})' for p, c in found_paths)}"
            )
            self.confidence += 10
            return True

        # Check root page for SSLVPN indicators
        resp = self.http_get("/")
        if resp and resp.text:
            body = resp.text.lower()
            if any(kw in body for kw in ["sslvpn", "virtual office", "netextender", "auth.html"]):
                self._add_evidence("SSLVPN indicators found in root page content")
                self.confidence += 5
                return True

        print("       [-] No SSLVPN interface detected")
        return False

    # ─── Phase 2: Cookie Handling Behavior ──────────────────────────────

    def _phase2_cookie_handling(self):
        """
        Analyze how the server handles various session cookie formats.

        Vulnerable versions exhibit distinct behavior when processing the
        'swap' cookie — they attempt deserialization before validation,
        producing different responses for different malformed values.

        We test with clearly invalid tokens to observe behavioral differences.
        """
        print("    ── Phase 2: Session Cookie Handling Analysis")

        # Test cases: various malformed cookie values
        # None of these are valid sessions — they test parsing behavior
        test_cookies = {
            "empty": "",
            "single_char": "A",
            "short_b64": base64.b64encode(b"\x00" * 4).decode(),
            "medium_b64": base64.b64encode(b"\x00" * 32).decode(),
            "long_b64": base64.b64encode(b"\x00" * 64).decode(),
            "invalid_b64": "!!!NOT_BASE64!!!",
            "null_bytes_b64": base64.b64encode(b"\x00" * 96).decode(),
        }

        results = {}
        auth_path = "/auth.html"

        # Baseline: no cookie
        baseline_resp = self.http_get(auth_path, allow_redirects=False)
        if baseline_resp:
            results["no_cookie"] = {
                "status": baseline_resp.status_code,
                "length": len(baseline_resp.text) if baseline_resp.text else 0,
                "headers": dict(baseline_resp.headers),
            }
            print(f"       Baseline (no cookie): {baseline_resp.status_code} "
                  f"({results['no_cookie']['length']} bytes)")

        # Test each malformed cookie
        for label, cookie_value in test_cookies.items():
            resp = self.http_get(
                auth_path,
                allow_redirects=False,
                headers={"Cookie": f"{COOKIE_NAME}={cookie_value}"},
            )
            if resp:
                results[label] = {
                    "status": resp.status_code,
                    "length": len(resp.text) if resp.text else 0,
                    "location": resp.headers.get("Location", ""),
                }
                print(f"       {label:20s}: {resp.status_code} "
                      f"({results[label]['length']} bytes)"
                      f"{' → ' + results[label]['location'] if results[label]['location'] else ''}")

        # Analyze results
        self._analyze_cookie_responses(results)

    def _analyze_cookie_responses(self, results: dict):
        """
        Look for behavioral signatures of the vulnerable code path.

        Vulnerable indicators:
        - Different status codes for different malformed cookie lengths
          (parser enters different code paths based on token structure)
        - Redirects to authenticated areas for specific cookie formats
        - Absence of error/rejection for null-byte cookies
        - Different Content-Length for base64 vs non-base64 cookies
          (indicates the server is attempting to decode/parse the cookie)
        """
        if len(results) < 3:
            return

        baseline = results.get("no_cookie", {})
        baseline_status = baseline.get("status")
        baseline_length = baseline.get("length", 0)

        # Check 1: Do different cookie lengths produce different responses?
        statuses = set()
        lengths = set()
        for label, data in results.items():
            if label == "no_cookie":
                continue
            statuses.add(data.get("status"))
            lengths.add(data.get("length"))

        if len(statuses) > 1:
            self._add_evidence(
                f"Server returns different status codes for different malformed cookies: "
                f"{statuses} — indicates cookie parsing/deserialization is occurring"
            )
            self.confidence += 20

        if len(lengths) > 2:
            self._add_evidence(
                f"Response body length varies with cookie format ({len(lengths)} distinct sizes) "
                f"— server processes cookie content before rejecting"
            )
            self.confidence += 15

        # Check 2: Does any malformed cookie produce a redirect to an authenticated area?
        for label, data in results.items():
            if label == "no_cookie":
                continue
            location = data.get("location", "").lower()
            if location and not any(kw in location for kw in ["auth", "login", "error"]):
                self._add_evidence(
                    f"CRITICAL: Malformed cookie '{label}' triggered redirect to "
                    f"'{data['location']}' — possible auth bypass code path reached"
                )
                self.confidence += 35

        # Check 3: Does base64 cookie get treated differently than non-base64?
        b64_results = {k: v for k, v in results.items()
                       if k in ("short_b64", "medium_b64", "long_b64", "null_bytes_b64")}
        non_b64_results = {k: v for k, v in results.items()
                          if k in ("invalid_b64", "single_char")}

        if b64_results and non_b64_results:
            b64_statuses = {v["status"] for v in b64_results.values()}
            non_b64_statuses = {v["status"] for v in non_b64_results.values()}
            if b64_statuses != non_b64_statuses:
                self._add_evidence(
                    f"Server treats base64-encoded cookies differently from invalid ones "
                    f"(b64 statuses: {b64_statuses}, non-b64: {non_b64_statuses}) "
                    f"— confirms cookie deserialization occurs before auth validation"
                )
                self.confidence += 20

        # Check 4: Does null-byte cookie get different treatment?
        null_result = results.get("null_bytes_b64", {})
        if null_result and null_result.get("status") != baseline_status:
            self._add_evidence(
                f"Null-byte padded cookie changes response "
                f"(baseline: {baseline_status}, null-pad: {null_result['status']}) "
                f"— vulnerable parser may be reachable"
            )
            self.confidence += 15

    # ─── Phase 3: Differential Response Analysis ────────────────────────

    def _phase3_differential_analysis(self):
        """
        Test protected endpoints for differential behavior with/without cookies.

        On patched firmware, protected endpoints uniformly redirect to login
        regardless of cookie content. Vulnerable firmware may leak information
        or behave differently.
        """
        print("    ── Phase 3: Protected Endpoint Differential Analysis")

        for path in SSLVPN_SESSION_PATHS:
            # Without cookie
            resp_clean = self.http_get(path, allow_redirects=False)
            if resp_clean is None:
                continue

            # With a structured but invalid session cookie
            fake_session = base64.b64encode(b"\x00" * 48 + b"\x01" * 16).decode()
            resp_cookie = self.http_get(
                path,
                allow_redirects=False,
                headers={"Cookie": f"{COOKIE_NAME}={fake_session}"},
            )
            if resp_cookie is None:
                continue

            clean_status = resp_clean.status_code
            cookie_status = resp_cookie.status_code
            clean_len = len(resp_clean.text) if resp_clean.text else 0
            cookie_len = len(resp_cookie.text) if resp_cookie.text else 0

            print(f"       {path:30s}  clean={clean_status}({clean_len}b)  "
                  f"cookie={cookie_status}({cookie_len}b)")

            # Differential detected
            if clean_status != cookie_status:
                self._add_evidence(
                    f"Differential response on {path}: "
                    f"no-cookie={clean_status}, with-cookie={cookie_status} "
                    f"— server enters different code path with crafted cookie"
                )
                self.confidence += 15

            elif abs(clean_len - cookie_len) > 100:
                self._add_evidence(
                    f"Response size differential on {path}: "
                    f"no-cookie={clean_len}b, with-cookie={cookie_len}b "
                    f"— server processes cookie and alters response"
                )
                self.confidence += 10

            # Check if cookie causes any set-cookie response (session creation)
            new_cookies = resp_cookie.headers.get("Set-Cookie", "")
            if new_cookies and "swap" in new_cookies.lower():
                self._add_evidence(
                    f"Server issues new session cookie in response to malformed input on {path} "
                    f"— vulnerable session creation logic may be reachable"
                )
                self.confidence += 20

    # ─── Phase 4: Patch Indicators ──────────────────────────────────────

    def _phase4_patch_indicators(self):
        """
        Check for indicators that the patch has been applied.

        Patched versions:
        - Return uniform 302→/auth.html for all invalid session cookies
        - Include additional validation headers
        - Don't leak differential timing
        """
        print("    ── Phase 4: Patch Indicator Check")

        # Timing analysis: patched versions reject malformed cookies immediately,
        # vulnerable versions spend time attempting deserialization
        timings = {}
        test_path = "/auth.html"

        # Baseline timing (no cookie)
        start = time.time()
        self.http_get(test_path, allow_redirects=False)
        timings["baseline"] = time.time() - start

        # Timing with large structured cookie (forces deeper parsing on vulnerable)
        large_cookie = base64.b64encode(b"\x41" * 512).decode()
        start = time.time()
        self.http_get(
            test_path,
            allow_redirects=False,
            headers={"Cookie": f"{COOKIE_NAME}={large_cookie}"},
        )
        timings["large_cookie"] = time.time() - start

        # Timing with very large cookie
        xlarge_cookie = base64.b64encode(b"\x42" * 2048).decode()
        start = time.time()
        self.http_get(
            test_path,
            allow_redirects=False,
            headers={"Cookie": f"{COOKIE_NAME}={xlarge_cookie}"},
        )
        timings["xlarge_cookie"] = time.time() - start

        for label, t in timings.items():
            print(f"       {label:20s}: {t*1000:.1f}ms")

        # If larger cookies take measurably longer, the parser is processing them
        baseline_ms = timings["baseline"] * 1000
        large_ms = timings.get("large_cookie", 0) * 1000
        xlarge_ms = timings.get("xlarge_cookie", 0) * 1000

        if xlarge_ms > 0 and large_ms > 0:
            if xlarge_ms > large_ms * 1.5 and large_ms > baseline_ms * 1.3:
                self._add_evidence(
                    f"Response time scales with cookie size "
                    f"(baseline={baseline_ms:.0f}ms, 512B={large_ms:.0f}ms, 2KB={xlarge_ms:.0f}ms) "
                    f"— server performs proportional parsing (pre-patch behavior)"
                )
                self.confidence += 15
            else:
                self._add_evidence(
                    f"Response time is uniform regardless of cookie size "
                    f"(baseline={baseline_ms:.0f}ms, 512B={large_ms:.0f}ms, 2KB={xlarge_ms:.0f}ms) "
                    f"— consistent with patched behavior (early rejection)"
                )
                self.confidence -= 10

        # Check firmware-specific headers or behaviors
        resp = self.http_get("/api/sonicos/version", allow_redirects=False)
        if resp and resp.status_code == 200 and resp.text:
            # If version is accessible, try to determine patch status
            version_text = resp.text
            print(f"       Version endpoint accessible: {resp.status_code}")
            self._add_evidence(f"Version API response (check firmware): {version_text[:200]}")
        else:
            print(f"       Version endpoint: {resp.status_code if resp else 'unreachable'}")

    # ─── Verdict ────────────────────────────────────────────────────────

    def _compute_verdict(self):
        """Determine final vulnerability verdict based on accumulated confidence."""
        if self.confidence >= 60:
            self.verdict = "CONFIRMED"
        elif self.confidence >= 35:
            self.verdict = "LIKELY VULNERABLE"
        elif self.confidence >= 15:
            self.verdict = "POSSIBLY VULNERABLE"
        elif self.confidence <= -5:
            self.verdict = "LIKELY PATCHED"
        else:
            self.verdict = "INCONCLUSIVE"

    def _add_evidence(self, text: str):
        """Record an evidence item."""
        self.evidence.append(text)

    def _build_result(self) -> dict:
        """Compile final result."""
        print()
        print(f"    ┌─────────────────────────────────────────────────")
        print(f"    │ CVE-2024-53704 VERDICT: {self.verdict}")
        print(f"    │ Confidence: {max(0, self.confidence)}%")
        print(f"    │ Evidence items: {len(self.evidence)}")
        print(f"    └─────────────────────────────────────────────────")

        issues = []
        if self.verdict in ("CONFIRMED", "LIKELY VULNERABLE"):
            issues.append({
                "title": f"CVE-2024-53704: SSLVPN Auth Bypass — {self.verdict}",
                "severity": "CRITICAL",
                "description": (
                    "The SSLVPN authentication mechanism exhibits behavioral patterns "
                    "consistent with CVE-2024-53704. The server processes malformed session "
                    "cookies through a deserialization path that lacks proper validation, "
                    "potentially allowing unauthenticated access to the SSLVPN portal.\n\n"
                    f"Confidence: {max(0, self.confidence)}%"
                ),
                "evidence": "\n".join(f"• {e}" for e in self.evidence),
                "remediation": (
                    "1. Update SonicOS to 7.1.3-7015+ or 8.0.0-8037+ IMMEDIATELY\n"
                    "2. Restrict SSLVPN access to known IP ranges via GeoIP/ACL\n"
                    "3. Enable MFA for all SSLVPN users\n"
                    "4. Monitor logs for anomalous SSLVPN session creation\n"
                    "5. Consider disabling SSLVPN until patched if not business-critical"
                ),
                "cve": "CVE-2024-53704",
                "cvss": 9.8,
            })
        elif self.verdict == "POSSIBLY VULNERABLE":
            issues.append({
                "title": f"CVE-2024-53704: SSLVPN Auth Bypass — {self.verdict}",
                "severity": "HIGH",
                "description": (
                    "Some behavioral indicators of CVE-2024-53704 were detected but "
                    "confidence is not high enough to confirm. Manual verification of "
                    f"firmware version is recommended.\n\nConfidence: {max(0, self.confidence)}%"
                ),
                "evidence": "\n".join(f"• {e}" for e in self.evidence),
                "remediation": (
                    "1. Verify firmware version from admin console (System > Status)\n"
                    "2. If pre-7.1.3-7015 or pre-8.0.0-8037, update immediately\n"
                    "3. Enable MFA for SSLVPN as defense-in-depth"
                ),
                "cve": "CVE-2024-53704",
                "cvss": 9.8,
            })
        else:
            issues.append({
                "title": f"CVE-2024-53704: SSLVPN Auth Bypass — {self.verdict}",
                "severity": "INFO",
                "description": (
                    f"Validation result: {self.verdict}. "
                    f"Confidence: {max(0, self.confidence)}%\n"
                    "Manual verification of firmware version recommended."
                ),
                "evidence": "\n".join(f"• {e}" for e in self.evidence),
                "remediation": "Verify firmware version from admin console.",
                "cve": "CVE-2024-53704",
                "cvss": 9.8,
            })

        return {
            "module": "cve_2024_53704_validator",
            "cve": "CVE-2024-53704",
            "verdict": self.verdict,
            "confidence": max(0, self.confidence),
            "evidence": self.evidence,
            "issues": issues,
        }
