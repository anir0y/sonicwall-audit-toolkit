"""
SSL/TLS Configuration Auditor for SonicWall appliances.

Uses only stdlib ssl module (no cryptography dependency).

Checks:
- Certificate validity, expiry, self-signed status
- Protocol versions (SSLv3, TLS 1.0, 1.1, 1.2, 1.3)
- Cipher suite strength
- Known SSL/TLS vulnerabilities
- HSTS header presence
"""

import ssl
import socket
import datetime

from modules.base import BaseAuditor


WEAK_CIPHERS_KEYWORDS = [
    "RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "anon", "RC2",
]


class SSLAuditor(BaseAuditor):
    """Audit SSL/TLS configuration of a SonicWall appliance."""

    def run(self) -> dict:
        self.log("Starting SSL/TLS audit")
        self._check_certificate()
        self._check_protocols()
        self._check_cipher_suites()
        self._check_hsts()
        return {"module": "ssl", "issues": self.issues}

    def _get_peer_cert(self) -> dict | None:
        """Retrieve the parsed certificate dict from the target."""
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((self.target, self.port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.target) as ssock:
                    # binary_form=False returns a parsed dict (only when CERT_REQUIRED or after handshake)
                    # With CERT_NONE, getpeercert(False) returns empty dict, so use binary + decode
                    der_cert = ssock.getpeercert(binary_form=True)
                    # Also try the parsed form — works on some Python versions even with CERT_NONE
                    parsed = ssock.getpeercert(binary_form=False)
                    return {"der": der_cert, "parsed": parsed, "cipher": ssock.cipher()}
        except Exception as e:
            self.log(f"Failed to get certificate: {e}")
            return None

    def _check_certificate(self):
        """Analyze the server certificate using stdlib ssl."""
        self.log("Checking certificate...")

        cert_info = self._get_peer_cert()
        if cert_info is None or cert_info["der"] is None:
            self.add_issue(
                title="Cannot retrieve SSL certificate",
                severity="HIGH",
                description="Unable to connect and retrieve the SSL certificate from the target.",
                remediation="Verify the target is reachable and SSL is enabled.",
            )
            return

        # Use openssl s_client style parsing via ssl.DER_cert_to_PEM_cert + manual decode
        der_cert = cert_info["der"]
        parsed = cert_info["parsed"]

        # The parsed dict may be empty with CERT_NONE. Decode DER manually using ssl helper.
        # We can use ssl._ssl._test_decode_cert on a temp file, or use the PEM for display.
        pem_cert = ssl.DER_cert_to_PEM_cert(der_cert)

        # Extract info by reconnecting with CERT_REQUIRED but no verification
        cert_details = self._get_cert_details()

        if cert_details:
            subject = cert_details.get("subject", ())
            issuer = cert_details.get("issuer", ())
            not_after_str = cert_details.get("notAfter", "")
            not_before_str = cert_details.get("notBefore", "")

            subject_str = self._dn_to_string(subject)
            issuer_str = self._dn_to_string(issuer)

            # --- Expiry ---
            if not_after_str:
                try:
                    not_after = datetime.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                    not_before = datetime.datetime.strptime(not_before_str, "%b %d %H:%M:%S %Y %Z") if not_before_str else None
                    now = datetime.datetime.utcnow()
                    days_left = (not_after - now).days

                    if now > not_after:
                        self.add_issue(
                            title="SSL certificate has expired",
                            severity="HIGH",
                            description=f"Certificate expired on {not_after.isoformat()}.",
                            evidence=f"notAfter={not_after_str}, expired {abs(days_left)} days ago",
                            remediation="Renew the SSL certificate immediately.",
                        )
                    elif days_left < 30:
                        self.add_issue(
                            title="SSL certificate expiring soon",
                            severity="MEDIUM",
                            description=f"Certificate expires in {days_left} days ({not_after.isoformat()}).",
                            evidence=f"notAfter={not_after_str}",
                            remediation="Plan certificate renewal before expiration.",
                        )
                    else:
                        self.log(f"Certificate valid for {days_left} more days")
                except ValueError as e:
                    self.log(f"Could not parse certificate dates: {e}")

            # --- Self-signed ---
            if subject_str and issuer_str and subject_str == issuer_str:
                self.add_issue(
                    title="Self-signed SSL certificate",
                    severity="MEDIUM",
                    description="The certificate is self-signed, which provides no third-party trust.",
                    evidence=f"Issuer == Subject: {issuer_str}",
                    remediation="Replace with a certificate from a trusted CA for production use.",
                )

            # --- Certificate details (informational) ---
            serial = cert_details.get("serialNumber", "unknown")
            san = cert_details.get("subjectAltName", ())
            san_str = ", ".join(f"{t}={v}" for t, v in san) if san else "none"

            self.add_issue(
                title="Certificate details",
                severity="INFO",
                description=(
                    f"Subject: {subject_str}\n"
                    f"Issuer: {issuer_str}\n"
                    f"Valid: {not_before_str} to {not_after_str}\n"
                    f"Serial: {serial}\n"
                    f"SAN: {san_str}"
                ),
            )
        else:
            # Fallback: just report DER was obtained
            self.add_issue(
                title="Certificate retrieved (limited parsing)",
                severity="INFO",
                description="Certificate was retrieved but detailed parsing requires server verification bypass. "
                           "PEM certificate available in evidence.",
                evidence=pem_cert[:200] + "...",
            )

    def _get_cert_details(self) -> dict | None:
        """
        Get parsed certificate details by connecting with verification enabled
        against a custom trust that accepts anything.
        """
        import tempfile
        import os

        # First get the DER, save as PEM, then use it as its own CA to enable parsing
        try:
            ctx1 = ssl.create_default_context()
            ctx1.check_hostname = False
            ctx1.verify_mode = ssl.CERT_NONE
            with socket.create_connection((self.target, self.port), timeout=self.timeout) as sock:
                with ctx1.wrap_socket(sock, server_hostname=self.target) as ssock:
                    der = ssock.getpeercert(binary_form=True)

            pem = ssl.DER_cert_to_PEM_cert(der)

            # Write PEM to temp file and use as CA cert
            with tempfile.NamedTemporaryFile(mode="w", suffix=".pem", delete=False) as f:
                f.write(pem)
                ca_file = f.name

            try:
                ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx2.check_hostname = False
                ctx2.verify_mode = ssl.CERT_REQUIRED
                ctx2.load_verify_locations(ca_file)

                with socket.create_connection((self.target, self.port), timeout=self.timeout) as sock:
                    with ctx2.wrap_socket(sock, server_hostname=self.target) as ssock:
                        return ssock.getpeercert(binary_form=False)
            finally:
                os.unlink(ca_file)

        except Exception as e:
            self.log(f"Cert detail parsing fallback: {e}")
            return None

    @staticmethod
    def _dn_to_string(dn_tuple) -> str:
        """Convert ssl module's DN tuple to a readable string."""
        parts = []
        for rdn in dn_tuple:
            for attr_type, attr_value in rdn:
                parts.append(f"{attr_type}={attr_value}")
        return ", ".join(parts)

    def _check_protocols(self):
        """Test which SSL/TLS protocol versions are accepted."""
        self.log("Checking protocol versions...")

        # Test deprecated protocols
        protocol_tests = [
            ("SSLv3",  self._test_protocol_version, (ssl.TLSVersion.SSLv3,)),
            ("TLSv1.0", self._test_protocol_version, (ssl.TLSVersion.TLSv1,)),
            ("TLSv1.1", self._test_protocol_version, (ssl.TLSVersion.TLSv1_1,)),
            ("TLSv1.2", self._test_protocol_version, (ssl.TLSVersion.TLSv1_2,)),
        ]

        for proto_name, test_fn, args in protocol_tests:
            try:
                supported = test_fn(*args)
            except AttributeError:
                # Some Python builds don't have all TLSVersion constants
                supported = False

            if supported and proto_name == "SSLv3":
                self.add_issue(
                    title=f"{proto_name} is enabled",
                    severity="CRITICAL",
                    description=f"{proto_name} is cryptographically broken (POODLE, etc.).",
                    evidence=f"Successful handshake with {proto_name}",
                    remediation=f"Disable {proto_name} on the appliance.",
                    cve="CVE-2014-3566",
                    cvss=3.4,
                )
            elif supported and proto_name == "TLSv1.0":
                self.add_issue(
                    title=f"{proto_name} is enabled",
                    severity="HIGH",
                    description=f"{proto_name} is deprecated and vulnerable to BEAST, CRIME, etc.",
                    evidence=f"Successful handshake with {proto_name}",
                    remediation=f"Disable {proto_name}. Use TLS 1.2+ only.",
                )
            elif supported and proto_name == "TLSv1.1":
                self.add_issue(
                    title=f"{proto_name} is enabled",
                    severity="MEDIUM",
                    description=f"{proto_name} is deprecated per RFC 8996.",
                    evidence=f"Successful handshake with {proto_name}",
                    remediation=f"Disable {proto_name}. Use TLS 1.2+ only.",
                )
            elif supported:
                self.log(f"{proto_name}: supported (OK)")
            else:
                self.log(f"{proto_name}: not supported")

        # Check TLS 1.3 support
        tls13 = self._test_tls13()
        if tls13:
            self.log("TLSv1.3: supported (OK)")
        else:
            self.add_issue(
                title="TLS 1.3 not supported",
                severity="LOW",
                description="TLS 1.3 is not supported. While TLS 1.2 is acceptable, TLS 1.3 provides better security.",
                remediation="Enable TLS 1.3 if the firmware supports it.",
            )

    def _test_protocol_version(self, version) -> bool:
        """Attempt a handshake constraining to a single TLS version."""
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = version
            ctx.maximum_version = version
            try:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                ctx.set_ciphers("DEFAULT")
            with socket.create_connection((self.target, self.port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.target) as ssock:
                    ssock.do_handshake()
                    return True
        except (ssl.SSLError, ConnectionError, OSError, ValueError):
            return False

    def _test_tls13(self) -> bool:
        """Check TLS 1.3 support."""
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            with socket.create_connection((self.target, self.port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.target) as ssock:
                    ssock.do_handshake()
                    return True
        except (ssl.SSLError, ConnectionError, OSError, AttributeError):
            return False

    def _check_cipher_suites(self):
        """Enumerate accepted cipher suites and flag weak ones."""
        self.log("Checking cipher suites...")
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
            except ssl.SSLError:
                ctx.set_ciphers("ALL:COMPLEMENTOFALL")

            with socket.create_connection((self.target, self.port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.target) as ssock:
                    cipher = ssock.cipher()
                    if cipher:
                        name, version, bits = cipher
                        self.log(f"Negotiated cipher: {name} ({version}, {bits} bits)")

                        # Check for weak cipher
                        for weak in WEAK_CIPHERS_KEYWORDS:
                            if weak.upper() in name.upper():
                                self.add_issue(
                                    title=f"Weak cipher negotiated: {name}",
                                    severity="HIGH",
                                    description=f"Server negotiated weak cipher {name} with {bits} bits.",
                                    evidence=f"Cipher: {name}, Protocol: {version}, Bits: {bits}",
                                    remediation="Disable weak cipher suites on the appliance.",
                                )
                                break
                        else:
                            if bits and bits < 128:
                                self.add_issue(
                                    title=f"Low-strength cipher: {name} ({bits} bits)",
                                    severity="MEDIUM",
                                    description=f"Cipher {name} uses only {bits}-bit encryption.",
                                    evidence=f"Cipher: {name}, Bits: {bits}",
                                    remediation="Configure minimum 128-bit cipher suites.",
                                )
        except Exception as e:
            self.log(f"Cipher check error: {e}")

    def _check_hsts(self):
        """Check for HTTP Strict Transport Security header."""
        self.log("Checking HSTS header...")
        resp = self.http_get("/")
        if resp is None:
            return

        hsts = resp.headers.get("Strict-Transport-Security")
        if not hsts:
            self.add_issue(
                title="HSTS header not set",
                severity="LOW",
                description="The Strict-Transport-Security header is missing, allowing protocol downgrade attacks.",
                evidence=f"Response headers: {dict(resp.headers)}",
                remediation="Enable HSTS with a max-age of at least 31536000 (1 year).",
            )
        else:
            self.log(f"HSTS present: {hsts}")
            if "max-age=" in hsts:
                try:
                    max_age = int(hsts.split("max-age=")[1].split(";")[0].strip())
                    if max_age < 31536000:
                        self.add_issue(
                            title=f"HSTS max-age too short: {max_age}s",
                            severity="LOW",
                            description=f"HSTS max-age is {max_age} seconds. Recommended minimum is 31536000 (1 year).",
                            evidence=f"HSTS header: {hsts}",
                            remediation="Set HSTS max-age to at least 31536000.",
                        )
                except (ValueError, IndexError):
                    pass
