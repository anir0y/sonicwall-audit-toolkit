"""Base auditor class with shared utilities."""

import socket
import ssl
import requests
import urllib3
from typing import Optional

# Suppress InsecureRequestWarning — we're testing appliances with self-signed certs
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class BaseAuditor:
    """Base class for all audit modules."""

    def __init__(self, target: str, port: int = 443, timeout: int = 10, verbose: bool = False):
        self.target = target
        self.port = port
        self.timeout = timeout
        self.verbose = verbose
        self.base_url = f"https://{target}:{port}"
        self.issues = []

    def log(self, msg: str):
        """Print if verbose mode is enabled."""
        if self.verbose:
            print(f"    [*] {msg}")

    def add_issue(
        self,
        title: str,
        severity: str,
        description: str,
        evidence: str = "",
        remediation: str = "",
        cve: str = "",
        cvss: float = 0.0,
    ):
        """Record a finding."""
        issue = {
            "title": title,
            "severity": severity.upper(),
            "description": description,
            "evidence": evidence,
            "remediation": remediation,
        }
        if cve:
            issue["cve"] = cve
        if cvss > 0:
            issue["cvss"] = cvss
        self.issues.append(issue)
        severity_markers = {
            "CRITICAL": "‼",
            "HIGH": "!",
            "MEDIUM": "~",
            "LOW": "-",
            "INFO": "·",
        }
        marker = severity_markers.get(severity.upper(), "?")
        print(f"    [{marker}] {severity.upper()}: {title}")

    def http_get(
        self,
        path: str,
        allow_redirects: bool = True,
        headers: Optional[dict] = None,
    ) -> Optional[requests.Response]:
        """Make an HTTPS GET request to the target, ignoring cert errors."""
        url = f"{self.base_url}{path}"
        self.log(f"GET {url}")
        try:
            resp = requests.get(
                url,
                timeout=self.timeout,
                verify=False,
                allow_redirects=allow_redirects,
                headers=headers or {},
            )
            return resp
        except requests.exceptions.ConnectionError as e:
            self.log(f"Connection error: {e}")
            return None
        except requests.exceptions.Timeout:
            self.log(f"Timeout connecting to {url}")
            return None
        except Exception as e:
            self.log(f"Request error: {e}")
            return None

    def http_post(
        self,
        path: str,
        data: Optional[dict] = None,
        json_data: Optional[dict] = None,
        headers: Optional[dict] = None,
        allow_redirects: bool = True,
    ) -> Optional[requests.Response]:
        """Make an HTTPS POST request to the target."""
        url = f"{self.base_url}{path}"
        self.log(f"POST {url}")
        try:
            resp = requests.post(
                url,
                timeout=self.timeout,
                verify=False,
                data=data,
                json=json_data,
                headers=headers or {},
                allow_redirects=allow_redirects,
            )
            return resp
        except requests.exceptions.ConnectionError as e:
            self.log(f"Connection error: {e}")
            return None
        except requests.exceptions.Timeout:
            self.log(f"Timeout connecting to {url}")
            return None
        except Exception as e:
            self.log(f"Request error: {e}")
            return None

    def tcp_connect(self) -> Optional[socket.socket]:
        """Open a raw TCP connection to target:port."""
        try:
            sock = socket.create_connection(
                (self.target, self.port), timeout=self.timeout
            )
            return sock
        except Exception as e:
            self.log(f"TCP connect failed: {e}")
            return None

    def run(self) -> dict:
        """Override in subclasses. Must return dict with 'issues' key."""
        raise NotImplementedError
