#!/usr/bin/env python3
"""
SonicWall Security Audit Toolkit
=================================
Automated security assessment framework for SonicWall appliances.
Designed for authorized penetration testing engagements only.

Usage:
    python3 sonicwall_audit.py --target <host> --port <port> [--modules all|ssl,cve,auth,web]

Requirements:
    pip install -r requirements.txt

Author: Security Automation Framework
License: For authorized testing only
"""

import argparse
import sys
import json
import os
import datetime
from pathlib import Path

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules.ssl_audit import SSLAuditor
from modules.cve_scanner import CVEScanner
from modules.auth_tester import AuthTester
from modules.web_interface import WebInterfaceAuditor
from modules.report_generator import ReportGenerator


BANNER = """
╔══════════════════════════════════════════════════╗
║       SonicWall Security Audit Toolkit           ║
║       Authorized Testing Only                    ║
╚══════════════════════════════════════════════════╝
"""

AVAILABLE_MODULES = {
    "ssl":  ("SSL/TLS Configuration Audit", SSLAuditor),
    "cve":  ("Known CVE Detection", CVEScanner),
    "auth": ("Authentication Security Testing", AuthTester),
    "web":  ("Web Interface Security Audit", WebInterfaceAuditor),
}


def parse_args():
    parser = argparse.ArgumentParser(
        description="SonicWall Security Audit Toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Example: python3 sonicwall_audit.py --target 192.168.1.1 --port 8443 --modules all",
    )
    parser.add_argument(
        "--target", "-t", required=True, help="Target SonicWall IP or hostname"
    )
    parser.add_argument(
        "--port", "-p", type=int, default=443, help="Management port (default: 443)"
    )
    parser.add_argument(
        "--modules",
        "-m",
        default="all",
        help="Comma-separated modules to run: ssl,cve,auth,web or 'all' (default: all)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="Connection timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "--output-dir",
        "-o",
        default="reports",
        help="Output directory for reports (default: reports/)",
    )
    parser.add_argument(
        "--format",
        choices=["json", "text", "both"],
        default="both",
        help="Report format (default: both)",
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true", help="Enable verbose output"
    )
    parser.add_argument(
        "--no-color", action="store_true", help="Disable colored output"
    )
    return parser.parse_args()


def confirm_authorization():
    """Require explicit confirmation before running."""
    print("\n⚠  AUTHORIZATION CHECK")
    print("─" * 50)
    print("This toolkit performs active security testing.")
    print("You MUST have written authorization from the")
    print("device owner before proceeding.\n")
    response = input("Do you have authorization to test this target? [yes/NO]: ")
    if response.strip().lower() not in ("yes", "y"):
        print("\n✗ Testing aborted. Obtain authorization before proceeding.")
        sys.exit(1)
    print()


def resolve_modules(module_arg: str) -> list:
    """Parse module selection argument."""
    if module_arg.strip().lower() == "all":
        return list(AVAILABLE_MODULES.keys())

    requested = [m.strip().lower() for m in module_arg.split(",")]
    valid = []
    for m in requested:
        if m in AVAILABLE_MODULES:
            valid.append(m)
        else:
            print(f"⚠  Unknown module '{m}', skipping. Available: {list(AVAILABLE_MODULES.keys())}")
    if not valid:
        print("✗ No valid modules selected.")
        sys.exit(1)
    return valid


def main():
    print(BANNER)
    args = parse_args()

    # Authorization gate
    confirm_authorization()

    target = args.target
    port = args.port
    timeout = args.timeout
    modules_to_run = resolve_modules(args.modules)

    base_url = f"https://{target}:{port}"
    print(f"Target:   {base_url}")
    print(f"Modules:  {', '.join(modules_to_run)}")
    print(f"Timeout:  {timeout}s")
    print(f"Output:   {args.output_dir}/")
    print("─" * 50)

    # Collect all findings
    all_findings = {
        "meta": {
            "target": target,
            "port": port,
            "base_url": base_url,
            "scan_start": datetime.datetime.utcnow().isoformat() + "Z",
            "modules_run": modules_to_run,
        },
        "results": {},
    }

    for mod_key in modules_to_run:
        mod_name, mod_class = AVAILABLE_MODULES[mod_key]
        print(f"\n{'═' * 50}")
        print(f"  Running: {mod_name}")
        print(f"{'═' * 50}")

        try:
            auditor = mod_class(
                target=target,
                port=port,
                timeout=timeout,
                verbose=args.verbose,
            )
            findings = auditor.run()
            all_findings["results"][mod_key] = findings

            # Print summary
            issues = findings.get("issues", [])
            critical = sum(1 for i in issues if i.get("severity") == "CRITICAL")
            high = sum(1 for i in issues if i.get("severity") == "HIGH")
            medium = sum(1 for i in issues if i.get("severity") == "MEDIUM")
            low = sum(1 for i in issues if i.get("severity") == "LOW")
            info = sum(1 for i in issues if i.get("severity") == "INFO")

            print(f"\n  Results: {len(issues)} findings")
            if critical:
                print(f"    CRITICAL: {critical}")
            if high:
                print(f"    HIGH:     {high}")
            if medium:
                print(f"    MEDIUM:   {medium}")
            if low:
                print(f"    LOW:      {low}")
            if info:
                print(f"    INFO:     {info}")

        except KeyboardInterrupt:
            print("\n\n✗ Scan interrupted by user.")
            sys.exit(130)
        except Exception as e:
            print(f"\n  ✗ Module error: {e}")
            all_findings["results"][mod_key] = {"error": str(e), "issues": []}

    all_findings["meta"]["scan_end"] = datetime.datetime.utcnow().isoformat() + "Z"

    # Generate reports
    print(f"\n{'═' * 50}")
    print(f"  Generating Reports")
    print(f"{'═' * 50}")

    reporter = ReportGenerator(
        findings=all_findings,
        output_dir=args.output_dir,
    )

    if args.format in ("json", "both"):
        json_path = reporter.write_json()
        print(f"  JSON report: {json_path}")

    if args.format in ("text", "both"):
        text_path = reporter.write_text()
        print(f"  Text report: {text_path}")

    # Final summary
    total_issues = sum(
        len(r.get("issues", []))
        for r in all_findings["results"].values()
    )
    total_critical = sum(
        sum(1 for i in r.get("issues", []) if i.get("severity") == "CRITICAL")
        for r in all_findings["results"].values()
    )
    total_high = sum(
        sum(1 for i in r.get("issues", []) if i.get("severity") == "HIGH")
        for r in all_findings["results"].values()
    )

    print(f"\n{'═' * 50}")
    print(f"  SCAN COMPLETE")
    print(f"  Total findings: {total_issues}")
    print(f"  Critical: {total_critical}  |  High: {total_high}")
    print(f"{'═' * 50}\n")

    # Exit code reflects findings
    if total_critical > 0:
        sys.exit(2)
    elif total_high > 0:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
