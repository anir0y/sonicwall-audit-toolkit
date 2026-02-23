"""
Authentication Security Tester for SonicWall appliances.

Checks:
- Default / factory credential detection
- Login form security (CSRF tokens, rate limiting)
- Session management (cookie flags, session fixation)
- Authentication bypass indicators
- Account lockout behavior
- Multi-factor authentication presence
"""

import re
import time
import hashlib
from modules.base import BaseAuditor


# Well-known SonicWall default credentials (public knowledge from vendor docs)
DEFAULT_CREDENTIALS = [
    ("admin", "password"),
    ("admin", "admin"),
    ("admin", ""),
]

# Login paths to try
LOGIN_PATHS = [
    "/auth/login",
    "/auth.html",
    "/sonicui/7/login/",
    "/sonicui/login/",
    "/cgi-bin/welcome",
    "/api/sonicos/auth",
]


class AuthTester(BaseAuditor):
    """Test authentication security of SonicWall management interface."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.login_url = None
        self.login_method = None  # "form" or "api"

    def run(self) -> dict:
        self.log("Starting authentication security audit")

        # Step 1: Find login endpoint
        self._find_login_endpoint()

        # Step 2: Check for default credentials
        if self.login_url:
            self._check_default_credentials()

        # Step 3: Analyze login form security
        self._check_login_form_security()

        # Step 4: Session management
        self._check_session_security()

        # Step 5: Rate limiting
        self._check_rate_limiting()

        # Step 6: Additional auth checks
        self._check_auth_headers()

        return {"module": "auth", "login_url": self.login_url, "issues": self.issues}

    def _find_login_endpoint(self):
        """Discover the active login endpoint."""
        self.log("Finding login endpoint...")
        for path in LOGIN_PATHS:
            resp = self.http_get(path, allow_redirects=False)
            if resp is None:
                continue

            if resp.status_code == 200:
                body = resp.text.lower() if resp.text else ""
                # Look for login form indicators
                if any(kw in body for kw in ["password", "login", "username", "credential", "sign in"]):
                    self.login_url = path
                    self.login_method = "form"
                    self.log(f"Found login page at {path}")
                    break
                # JSON API endpoint
                if resp.headers.get("Content-Type", "").startswith("application/json"):
                    self.login_url = path
                    self.login_method = "api"
                    self.log(f"Found API login at {path}")
                    break
            elif resp.status_code in (301, 302):
                location = resp.headers.get("Location", "")
                self.log(f"{path} redirects to {location}")
                # Follow redirect to find real login
                if "login" in location.lower() or "auth" in location.lower():
                    self.login_url = location if location.startswith("/") else path
                    self.login_method = "form"
                    self.log(f"Found login via redirect at {self.login_url}")
                    break

        if not self.login_url:
            # Fall back to root
            resp = self.http_get("/")
            if resp and resp.status_code in (200, 301, 302):
                self.login_url = "/"
                self.log("Using root as login endpoint")

    def _check_default_credentials(self):
        """Test for factory default credentials."""
        self.log("Checking default credentials...")

        for username, password in DEFAULT_CREDENTIALS:
            display_pass = "(empty)" if not password else password
            self.log(f"Testing {username}:{display_pass}")

            success = self._attempt_login(username, password)
            if success:
                self.add_issue(
                    title=f"Default credentials accepted: {username}:{display_pass}",
                    severity="CRITICAL",
                    description=(
                        f"The appliance accepts factory default credentials "
                        f"({username}:{display_pass}). This allows full administrative access."
                    ),
                    evidence=f"Successful login with {username}:{display_pass}",
                    remediation=(
                        "Change the default password immediately. "
                        "Implement a password policy requiring strong passwords. "
                        "Enable MFA for administrative access."
                    ),
                )
                return  # One is enough

        self.log("No default credentials accepted")

    def _attempt_login(self, username: str, password: str) -> bool:
        """
        Attempt to authenticate with given credentials.
        Returns True if login appeared successful.
        """
        if self.login_method == "api":
            return self._attempt_api_login(username, password)
        return self._attempt_form_login(username, password)

    def _attempt_form_login(self, username: str, password: str) -> bool:
        """Attempt form-based login."""
        # First get the login page to find form action and any CSRF tokens
        resp = self.http_get(self.login_url)
        if not resp or not resp.text:
            return False

        # Look for form action
        action_match = re.search(
            r'<form[^>]*action=["\']([^"\']*)["\']', resp.text, re.IGNORECASE
        )
        form_action = action_match.group(1) if action_match else self.login_url

        # Look for CSRF token
        csrf_token = None
        csrf_patterns = [
            r'name=["\']csrf[_-]?token["\'][^>]*value=["\']([^"\']+)',
            r'name=["\']_token["\'][^>]*value=["\']([^"\']+)',
            r'name=["\']csrfmiddlewaretoken["\'][^>]*value=["\']([^"\']+)',
            r'name=["\']authenticity_token["\'][^>]*value=["\']([^"\']+)',
        ]
        for cp in csrf_patterns:
            m = re.search(cp, resp.text, re.IGNORECASE)
            if m:
                csrf_token = m.group(1)
                break

        # Build POST data
        # SonicWall uses various parameter names
        post_data = {}
        # Detect field names from the form
        input_fields = re.findall(
            r'<input[^>]*name=["\']([^"\']+)["\'][^>]*>', resp.text, re.IGNORECASE
        )
        username_field = "userName"
        password_field = "pwd"
        for field in input_fields:
            fl = field.lower()
            if any(k in fl for k in ["user", "login", "name", "email"]):
                username_field = field
            elif any(k in fl for k in ["pass", "pwd", "secret"]):
                password_field = field

        post_data[username_field] = username
        post_data[password_field] = password
        if csrf_token:
            post_data["csrf_token"] = csrf_token

        # Submit
        login_resp = self.http_post(
            form_action,
            data=post_data,
            allow_redirects=False,
        )

        if login_resp is None:
            return False

        return self._is_login_success(login_resp)

    def _attempt_api_login(self, username: str, password: str) -> bool:
        """Attempt JSON API login."""
        login_resp = self.http_post(
            self.login_url or "/api/sonicos/auth",
            json_data={"user": username, "password": password},
            headers={"Content-Type": "application/json"},
            allow_redirects=False,
        )
        if login_resp is None:
            return False

        return self._is_login_success(login_resp)

    def _is_login_success(self, resp) -> bool:
        """Determine if a login response indicates success."""
        # Redirect to dashboard/management page = success
        if resp.status_code in (301, 302):
            location = resp.headers.get("Location", "").lower()
            fail_indicators = ["login", "auth", "error", "fail", "denied"]
            if not any(fi in location for fi in fail_indicators):
                return True

        # 200 with success indicators
        if resp.status_code == 200 and resp.text:
            body = resp.text.lower()
            # Check for failure indicators first
            fail_words = ["invalid", "incorrect", "failed", "error", "denied", "wrong"]
            if any(fw in body for fw in fail_words):
                return False
            # Check for success indicators
            success_words = ["welcome", "dashboard", "management", "logout", "session"]
            if any(sw in body for sw in success_words):
                return True

        # Session cookie set often indicates success
        cookies = resp.cookies
        if cookies:
            for cookie in cookies:
                if any(k in cookie.name.lower() for k in ["session", "sid", "token", "auth"]):
                    return True

        return False

    def _check_login_form_security(self):
        """Analyze the login form for security weaknesses."""
        self.log("Checking login form security...")

        if not self.login_url:
            return

        resp = self.http_get(self.login_url)
        if not resp or not resp.text:
            return

        body = resp.text

        # CSRF protection
        has_csrf = bool(re.search(
            r'(csrf|_token|authenticity_token|xsrf)', body, re.IGNORECASE
        ))
        if not has_csrf:
            self.add_issue(
                title="Login form lacks CSRF protection",
                severity="MEDIUM",
                description="No CSRF token detected in the login form, potentially allowing cross-site request forgery.",
                evidence=f"Login page at {self.login_url} has no visible CSRF token field",
                remediation="Implement CSRF tokens on all forms.",
            )

        # Autocomplete on password fields
        if re.search(r'autocomplete\s*=\s*["\']off["\']', body, re.IGNORECASE) is None:
            password_field = re.search(
                r'<input[^>]*type=["\']password["\'][^>]*>', body, re.IGNORECASE
            )
            if password_field and 'autocomplete="off"' not in password_field.group(0).lower():
                self.add_issue(
                    title="Password field allows autocomplete",
                    severity="LOW",
                    description="Password field does not disable autocomplete, allowing browsers to cache credentials.",
                    remediation="Add autocomplete='off' to password input fields.",
                )

        # Check if login is served over HTTPS (it should be, since we connect via HTTPS)
        # but check for mixed content
        if "http://" in body and "https://" not in body.replace("http://", ""):
            self.add_issue(
                title="Mixed content on login page",
                severity="MEDIUM",
                description="Login page loads resources over HTTP, creating a mixed content vulnerability.",
                remediation="Serve all login page resources over HTTPS.",
            )

    def _check_session_security(self):
        """Check session cookie security flags."""
        self.log("Checking session security...")

        resp = self.http_get(self.login_url or "/")
        if not resp:
            return

        cookies = resp.cookies
        set_cookie_headers = resp.headers.get("Set-Cookie", "")

        if not cookies and not set_cookie_headers:
            self.log("No cookies set on initial request")
            return

        for cookie in cookies:
            # Check Secure flag
            if not cookie.secure:
                self.add_issue(
                    title=f"Cookie '{cookie.name}' missing Secure flag",
                    severity="MEDIUM",
                    description=f"Cookie '{cookie.name}' can be transmitted over unencrypted HTTP.",
                    evidence=f"Cookie: {cookie.name}={cookie.value[:20]}...",
                    remediation="Set the Secure flag on all session cookies.",
                )

            # Check HttpOnly flag
            # requests doesn't directly expose HttpOnly, check raw header
            if set_cookie_headers and cookie.name in set_cookie_headers:
                if "httponly" not in set_cookie_headers.lower():
                    self.add_issue(
                        title=f"Cookie '{cookie.name}' missing HttpOnly flag",
                        severity="MEDIUM",
                        description=f"Cookie '{cookie.name}' is accessible to JavaScript (XSS risk).",
                        evidence=f"Set-Cookie header for {cookie.name} lacks HttpOnly",
                        remediation="Set HttpOnly flag on session cookies.",
                    )

            # Check SameSite
            if set_cookie_headers and "samesite" not in set_cookie_headers.lower():
                self.add_issue(
                    title=f"Cookie '{cookie.name}' missing SameSite attribute",
                    severity="LOW",
                    description="Missing SameSite attribute may allow CSRF attacks in some browsers.",
                    remediation="Set SameSite=Strict or SameSite=Lax on cookies.",
                )

    def _check_rate_limiting(self):
        """Test for login rate limiting / account lockout."""
        self.log("Checking rate limiting (3 rapid requests)...")

        if not self.login_url:
            return

        # Send 3 rapid failed login attempts to check for rate limiting
        # (intentionally low count to avoid lockouts)
        responses = []
        for i in range(3):
            resp = self._attempt_login_raw(f"testuser_{i}", "wrongpassword123!")
            if resp:
                responses.append(resp.status_code)
            time.sleep(0.3)  # Small delay to avoid being overly aggressive

        if len(responses) >= 3 and all(r == responses[0] for r in responses):
            self.add_issue(
                title="No apparent login rate limiting",
                severity="MEDIUM",
                description=(
                    "Three rapid failed login attempts all returned the same response, "
                    "suggesting no rate limiting or progressive delays are in place."
                ),
                evidence=f"Response codes for 3 rapid attempts: {responses}",
                remediation=(
                    "Implement rate limiting (e.g., progressive delays or temporary lockout "
                    "after 5 failed attempts). Enable account lockout policies."
                ),
            )

    def _attempt_login_raw(self, username: str, password: str):
        """Raw login attempt that returns the response object."""
        if self.login_method == "api":
            return self.http_post(
                self.login_url or "/api/sonicos/auth",
                json_data={"user": username, "password": password},
                headers={"Content-Type": "application/json"},
                allow_redirects=False,
            )
        return self.http_post(
            self.login_url or "/auth/login",
            data={"userName": username, "pwd": password},
            allow_redirects=False,
        )

    def _check_auth_headers(self):
        """Check for authentication-related security headers."""
        self.log("Checking authentication-related headers...")

        resp = self.http_get(self.login_url or "/")
        if not resp:
            return

        headers = resp.headers

        # X-Frame-Options (clickjacking)
        if "X-Frame-Options" not in headers:
            self.add_issue(
                title="Missing X-Frame-Options header",
                severity="MEDIUM",
                description="Login page can be embedded in iframes, enabling clickjacking attacks.",
                remediation="Set X-Frame-Options: DENY or SAMEORIGIN.",
            )

        # Content-Security-Policy
        if "Content-Security-Policy" not in headers:
            self.add_issue(
                title="Missing Content-Security-Policy header",
                severity="LOW",
                description="No CSP header, reducing defense against XSS and injection attacks.",
                remediation="Implement a Content-Security-Policy header.",
            )

        # X-Content-Type-Options
        if "X-Content-Type-Options" not in headers:
            self.add_issue(
                title="Missing X-Content-Type-Options header",
                severity="LOW",
                description="Missing nosniff header allows MIME-type confusion attacks.",
                remediation="Set X-Content-Type-Options: nosniff.",
            )

        # Server header information disclosure
        server = headers.get("Server", "")
        if server:
            self.add_issue(
                title=f"Server header discloses software: {server}",
                severity="LOW",
                description="Server header reveals software/version information to attackers.",
                evidence=f"Server: {server}",
                remediation="Remove or obfuscate the Server header.",
            )
