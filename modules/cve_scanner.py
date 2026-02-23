"""
Known CVE Scanner for SonicWall appliances.

Performs non-destructive fingerprinting and checks for indicators
of known SonicWall vulnerabilities. Does NOT attempt exploitation.

Checks:
- Firmware version fingerprinting from HTTP responses
- Known vulnerable paths and behaviors
- CVE indicators based on response patterns
"""

import re
from modules.base import BaseAuditor


# Known SonicWall CVEs with detection heuristics
# Each entry: (CVE ID, CVSS, severity, title, description, check_function_name, remediation)
SONICWALL_CVES = [
    {
        "cve": "CVE-2021-20016",
        "cvss": 9.8,
        "severity": "CRITICAL",
        "title": "SQL Injection in SMA 100 Series",
        "description": (
            "SQL injection vulnerability in SonicWall SMA 100 Series allows "
            "remote unauthenticated attackers to gain credential access."
        ),
        "check": "_check_cve_2021_20016",
        "remediation": "Update to firmware 10.2.0.5-29sv or later.",
        "affected_products": ["SMA 100", "SMA 200", "SMA 210", "SMA 400", "SMA 410", "SMA 500v"],
    },
    {
        "cve": "CVE-2021-20038",
        "cvss": 9.8,
        "severity": "CRITICAL",
        "title": "Stack-based Buffer Overflow in SMA 100 Series",
        "description": (
            "Unauthenticated stack-based buffer overflow in SonicWall SMA 100 Series "
            "appliances allows remote code execution."
        ),
        "check": "_check_cve_2021_20038",
        "remediation": "Update to firmware 10.2.1.3-27sv or later.",
        "affected_products": ["SMA 100"],
    },
    {
        "cve": "CVE-2023-0656",
        "cvss": 7.5,
        "severity": "HIGH",
        "title": "Stack-based Buffer Overflow in SonicOS",
        "description": (
            "Stack-based buffer overflow in SonicOS allows unauthenticated DoS "
            "and potential code execution via crafted HTTP requests."
        ),
        "check": "_check_cve_2023_0656",
        "remediation": "Update SonicOS to a patched version per SonicWall advisory SNWLID-2023-0004.",
        "affected_products": ["SonicOS"],
    },
    {
        "cve": "CVE-2023-44221",
        "cvss": 7.2,
        "severity": "HIGH",
        "title": "OS Command Injection in SMA 100 Series",
        "description": (
            "Improper neutralization of special elements in the SMA 100 management "
            "interface allows authenticated admin to inject OS commands."
        ),
        "check": "_check_cve_2023_44221",
        "remediation": "Update SMA 100 firmware to 10.2.1.10-62sv or later.",
        "affected_products": ["SMA 100"],
    },
    {
        "cve": "CVE-2024-40766",
        "cvss": 9.3,
        "severity": "CRITICAL",
        "title": "Improper Access Control in SonicOS",
        "description": (
            "Improper access control vulnerability in SonicOS management access and SSLVPN "
            "allows unauthorized resource access and may cause firewall crash."
        ),
        "check": "_check_cve_2024_40766",
        "remediation": "Update SonicOS immediately. Restrict management access. Enable MFA for SSLVPN.",
        "affected_products": ["SonicOS"],
    },
    {
        "cve": "CVE-2024-53704",
        "cvss": 9.8,
        "severity": "CRITICAL",
        "title": "SSLVPN Authentication Bypass in SonicOS",
        "description": (
            "Improper authentication in the SSLVPN mechanism of SonicOS allows "
            "remote attackers to bypass authentication."
        ),
        "check": "_check_cve_2024_53704",
        "remediation": "Update SonicOS to 7.1.3-7015 or 8.0.0-8037 or later.",
        "affected_products": ["SonicOS"],
    },
    {
        "cve": "CVE-2024-53705",
        "cvss": 6.5,
        "severity": "MEDIUM",
        "title": "SSRF in SonicOS SSH Management Interface",
        "description": (
            "Server-Side Request Forgery in SonicOS SSH management interface "
            "allows remote attackers to establish TCP connections to arbitrary hosts."
        ),
        "check": "_check_cve_2024_53705",
        "remediation": "Update SonicOS. Restrict SSH management access to trusted networks.",
        "affected_products": ["SonicOS"],
    },
    {
        "cve": "CVE-2025-23006",
        "cvss": 9.8,
        "severity": "CRITICAL",
        "title": "Deserialization RCE in SMA 1000 Series",
        "description": (
            "Pre-authentication deserialization vulnerability in SonicWall SMA 1000 Series "
            "AMC/CMC allows unauthenticated remote command execution."
        ),
        "check": "_check_cve_2025_23006",
        "remediation": "Update to SMA 1000 firmware 12.4.3-02854 or later. Restrict AMC/CMC access.",
        "affected_products": ["SMA 1000"],
    },
]


class CVEScanner(BaseAuditor):
    """Scan for known SonicWall CVEs via non-destructive fingerprinting."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.fingerprint = {}

    def run(self) -> dict:
        self.log("Starting CVE scan")

        # Step 1: Fingerprint the appliance
        self._fingerprint_appliance()

        # Step 2: Run CVE-specific checks
        for cve_info in SONICWALL_CVES:
            check_method = getattr(self, cve_info["check"], None)
            if check_method:
                try:
                    check_method(cve_info)
                except Exception as e:
                    self.log(f"Error in {cve_info['cve']} check: {e}")

        return {"module": "cve", "fingerprint": self.fingerprint, "issues": self.issues}

    def _fingerprint_appliance(self):
        """Gather appliance type and version info from HTTP responses."""
        self.log("Fingerprinting appliance...")

        resp = self.http_get("/")
        if resp is None:
            self.log("Cannot reach target for fingerprinting")
            return

        # Store raw data for checks
        self.fingerprint["status_code"] = resp.status_code
        self.fingerprint["headers"] = dict(resp.headers)
        self.fingerprint["server"] = resp.headers.get("Server", "")

        body = resp.text.lower() if resp.text else ""
        self.fingerprint["body_length"] = len(body)

        # SonicWall product detection patterns
        product_patterns = [
            (r"sonicwall", "SonicWall (generic)"),
            (r"sma\s*(\d+)", "SMA Series"),
            (r"sonicos", "SonicOS Firewall"),
            (r"sslvpn", "SSLVPN Interface"),
            (r"net\s*extender", "NetExtender"),
            (r"virtual\s*office", "Virtual Office / SSLVPN Portal"),
        ]

        detected = []
        for pattern, label in product_patterns:
            if re.search(pattern, body, re.IGNORECASE):
                detected.append(label)
            # Also check headers
            for hdr_val in resp.headers.values():
                if re.search(pattern, hdr_val, re.IGNORECASE):
                    if label not in detected:
                        detected.append(label)

        self.fingerprint["detected_products"] = detected

        # Try to extract version
        version_patterns = [
            r"(\d+\.\d+\.\d+[\.\-]\d+\w*)",
            r"version[:\s]+(\d+\.\d+\.\d+)",
            r"firmware[:\s]+(\d+\.\d+\.\d+)",
            r"SonicOS\s+(\d+\.\d+[\.\d]*)",
        ]
        versions_found = set()
        search_text = resp.text or ""
        for vp in version_patterns:
            matches = re.findall(vp, search_text, re.IGNORECASE)
            versions_found.update(matches)
        # Also scan specific paths
        for path in ["/api/sonicos/version", "/cgi-bin/welcome"]:
            r2 = self.http_get(path)
            if r2 and r2.status_code == 200 and r2.text:
                for vp in version_patterns:
                    matches = re.findall(vp, r2.text, re.IGNORECASE)
                    versions_found.update(matches)

        self.fingerprint["versions_detected"] = list(versions_found)

        if detected:
            self.add_issue(
                title=f"Appliance fingerprint: {', '.join(detected)}",
                severity="INFO",
                description=f"Detected product indicators: {detected}. "
                            f"Versions found: {list(versions_found) or 'none'}",
                evidence=f"Server header: {self.fingerprint['server']}",
            )
        else:
            self.add_issue(
                title="Could not fingerprint appliance type",
                severity="INFO",
                description="No SonicWall product indicators found in the default page.",
            )

        # Check common SonicWall paths for more info
        self._check_common_paths()

    def _check_common_paths(self):
        """Probe well-known SonicWall paths for information disclosure."""
        paths_to_check = [
            ("/auth.html", "SSLVPN login page"),
            ("/auth1.html", "SSLVPN alternate login"),
            ("/dana-na/", "SSL VPN path"),
            ("/cgi-bin/welcome", "CGI welcome page"),
            ("/api/sonicos/version", "SonicOS API version endpoint"),
            ("/sonicui/7/login/", "SonicOS 7 login UI"),
            ("/sonicui/login/", "SonicOS login UI"),
            ("/__sslvpnclient/", "SSLVPN client download"),
            ("/cgi-bin/sslvpnclient", "SSLVPN client CGI"),
        ]

        accessible = []
        for path, description in paths_to_check:
            resp = self.http_get(path, allow_redirects=False)
            if resp is not None and resp.status_code in (200, 301, 302):
                accessible.append((path, resp.status_code, description))
                self.log(f"  Found: {path} -> {resp.status_code} ({description})")

        if accessible:
            evidence_lines = [f"{p} ({code}) - {desc}" for p, code, desc in accessible]
            self.add_issue(
                title=f"Accessible management paths: {len(accessible)} found",
                severity="INFO",
                description="The following management/login paths are accessible.",
                evidence="\n".join(evidence_lines),
                remediation="Restrict management interface access to trusted networks only.",
            )

    # -------------------------------------------------------------------------
    # CVE-specific check methods (non-destructive / passive only)
    # -------------------------------------------------------------------------

    def _check_cve_2021_20016(self, cve_info):
        """CVE-2021-20016: SQL Injection in SMA 100 — check for SMA login paths."""
        self.log(f"Checking {cve_info['cve']}...")
        # Detection: presence of /cgi-bin/management endpoint (SMA-specific path)
        resp = self.http_get("/cgi-bin/management", allow_redirects=False)
        if resp and resp.status_code in (200, 301, 302, 401, 403):
            self.add_issue(
                title=cve_info["title"],
                severity=cve_info["severity"],
                description=cve_info["description"]
                    + "\n\nDetection: SMA management CGI endpoint is present. "
                    "Verify firmware version to determine if patched.",
                evidence=f"GET /cgi-bin/management -> {resp.status_code}",
                remediation=cve_info["remediation"],
                cve=cve_info["cve"],
                cvss=cve_info["cvss"],
            )

    def _check_cve_2021_20038(self, cve_info):
        """CVE-2021-20038: Buffer overflow in SMA 100 — check for vulnerable endpoint."""
        self.log(f"Checking {cve_info['cve']}...")
        # The vulnerable endpoint is the file explorer CGI
        resp = self.http_get("/cgi-bin/sslvpnclient", allow_redirects=False)
        if resp and resp.status_code in (200, 301, 302):
            self.add_issue(
                title=cve_info["title"],
                severity=cve_info["severity"],
                description=cve_info["description"]
                    + "\n\nDetection: SSLVPN client CGI endpoint accessible. "
                    "Verify firmware version.",
                evidence=f"GET /cgi-bin/sslvpnclient -> {resp.status_code}",
                remediation=cve_info["remediation"],
                cve=cve_info["cve"],
                cvss=cve_info["cvss"],
            )

    def _check_cve_2023_0656(self, cve_info):
        """CVE-2023-0656: SonicOS buffer overflow — fingerprint SonicOS presence."""
        self.log(f"Checking {cve_info['cve']}...")
        detected = self.fingerprint.get("detected_products", [])
        if any("SonicOS" in p for p in detected):
            self.add_issue(
                title=cve_info["title"],
                severity="MEDIUM",  # Downgrade: we can't confirm version
                description=cve_info["description"]
                    + "\n\nDetection: SonicOS fingerprint detected. "
                    "Cannot confirm firmware version remotely. Verify manually.",
                evidence=f"Detected products: {detected}",
                remediation=cve_info["remediation"],
                cve=cve_info["cve"],
                cvss=cve_info["cvss"],
            )

    def _check_cve_2023_44221(self, cve_info):
        """CVE-2023-44221: SMA 100 command injection (post-auth) — check SMA presence."""
        self.log(f"Checking {cve_info['cve']}...")
        detected = self.fingerprint.get("detected_products", [])
        if any("SMA" in p for p in detected):
            self.add_issue(
                title=cve_info["title"],
                severity="MEDIUM",  # Downgrade: post-auth + can't confirm version
                description=cve_info["description"]
                    + "\n\nDetection: SMA product fingerprint detected. "
                    "This is a post-authentication vulnerability. Verify firmware version.",
                evidence=f"Detected products: {detected}",
                remediation=cve_info["remediation"],
                cve=cve_info["cve"],
                cvss=cve_info["cvss"],
            )

    def _check_cve_2024_40766(self, cve_info):
        """CVE-2024-40766: SonicOS access control — check management interface exposure."""
        self.log(f"Checking {cve_info['cve']}...")
        # Check for SonicOS management interface
        for path in ["/sonicui/7/login/", "/sonicui/login/"]:
            resp = self.http_get(path, allow_redirects=False)
            if resp and resp.status_code in (200, 301, 302):
                self.add_issue(
                    title=cve_info["title"],
                    severity=cve_info["severity"],
                    description=cve_info["description"]
                        + "\n\nDetection: SonicOS management login page accessible from this network. "
                        "Actively exploited in the wild. Verify firmware version urgently.",
                    evidence=f"GET {path} -> {resp.status_code}",
                    remediation=cve_info["remediation"],
                    cve=cve_info["cve"],
                    cvss=cve_info["cvss"],
                )
                return  # Only report once

    def _check_cve_2024_53704(self, cve_info):
        """CVE-2024-53704: SSLVPN auth bypass — check for SSLVPN presence."""
        self.log(f"Checking {cve_info['cve']}...")
        detected = self.fingerprint.get("detected_products", [])
        sslvpn_detected = any("SSLVPN" in p or "Virtual Office" in p for p in detected)

        if not sslvpn_detected:
            # Also check the auth endpoint directly
            resp = self.http_get("/auth.html", allow_redirects=False)
            if resp and resp.status_code in (200, 301, 302):
                sslvpn_detected = True

        if sslvpn_detected:
            self.add_issue(
                title=cve_info["title"],
                severity=cve_info["severity"],
                description=cve_info["description"]
                    + "\n\nDetection: SSLVPN interface is accessible. "
                    "This is a critical auth bypass. Verify firmware version immediately.",
                evidence=f"SSLVPN interface detected. Products: {detected}",
                remediation=cve_info["remediation"],
                cve=cve_info["cve"],
                cvss=cve_info["cvss"],
            )

    def _check_cve_2024_53705(self, cve_info):
        """CVE-2024-53705: SonicOS SSRF — informational based on SonicOS presence."""
        self.log(f"Checking {cve_info['cve']}...")
        detected = self.fingerprint.get("detected_products", [])
        if any("SonicOS" in p for p in detected):
            self.add_issue(
                title=cve_info["title"],
                severity="LOW",  # Downgrade: requires SSH + can't confirm
                description=cve_info["description"]
                    + "\n\nDetection: SonicOS detected. This vulnerability affects the SSH management "
                    "interface. Verify if SSH management is exposed and firmware is patched.",
                evidence=f"Detected products: {detected}",
                remediation=cve_info["remediation"],
                cve=cve_info["cve"],
                cvss=cve_info["cvss"],
            )

    def _check_cve_2025_23006(self, cve_info):
        """CVE-2025-23006: SMA 1000 deserialization — check for AMC/CMC paths."""
        self.log(f"Checking {cve_info['cve']}...")
        # SMA 1000 AMC paths
        for path in ["/appliance/login", "/central-management/", "/amc/"]:
            resp = self.http_get(path, allow_redirects=False)
            if resp and resp.status_code in (200, 301, 302):
                self.add_issue(
                    title=cve_info["title"],
                    severity=cve_info["severity"],
                    description=cve_info["description"]
                        + "\n\nDetection: SMA 1000 management path accessible. "
                        "Actively exploited as zero-day. Patch urgently.",
                    evidence=f"GET {path} -> {resp.status_code}",
                    remediation=cve_info["remediation"],
                    cve=cve_info["cve"],
                    cvss=cve_info["cvss"],
                )
                return
