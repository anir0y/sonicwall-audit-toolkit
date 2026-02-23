#!/usr/bin/env python3
"""
Deep CVE Validator — CVE-2024-53704 & CVE-2021-20038
=====================================================

Runs focused, multi-phase behavioral analysis against a SonicWall target
to determine whether these two critical CVEs are present.

All tests are NON-DESTRUCTIVE:
- No exploitation payloads
- No authentication bypass attempts
- Max input length 2000 bytes (overflow threshold ~4096)
- Printable ASCII only

Usage:
    python3 validate_cves.py --target <host> --port <port> [-v]
"""

import argparse
import sys
import os
import json
import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules.cve_2024_53704_validator import CVE202453704Validator
from modules.cve_2021_20038_validator import CVE202120038Validator
from modules.report_generator import ReportGenerator


BANNER = """
╔══════════════════════════════════════════════════╗
║   Deep CVE Validator                             ║
║   CVE-2024-53704  |  CVE-2021-20038             ║
║   Non-destructive behavioral analysis            ║
╚══════════════════════════════════════════════════╝
"""


def parse_args():
    parser = argparse.ArgumentParser(description="Deep CVE Validator for SonicWall")
    parser.add_argument("--target", "-t", required=True, help="Target IP or hostname")
    parser.add_argument("--port", "-p", type=int, default=443, help="HTTPS port (default: 443)")
    parser.add_argument("--timeout", type=int, default=10, help="Timeout in seconds (default: 10)")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    parser.add_argument("--output-dir", "-o", default="reports", help="Report output directory")
    parser.add_argument(
        "--cve",
        choices=["all", "2024-53704", "2021-20038"],
        default="all",
        help="Which CVE to validate (default: all)",
    )
    return parser.parse_args()


def main():
    print(BANNER)
    args = parse_args()

    # Authorization gate
    print("⚠  AUTHORIZATION CHECK")
    print("─" * 50)
    print("This tool performs active security testing.")
    print("All tests are non-destructive (no exploitation).")
    print("You MUST have authorization from the device owner.\n")
    confirm = input("Do you have authorization? [yes/NO]: ")
    if confirm.strip().lower() not in ("yes", "y"):
        print("\n✗ Aborted.")
        sys.exit(1)
    print()

    target = args.target
    port = args.port
    base_url = f"https://{target}:{port}"

    print(f"Target:  {base_url}")
    print(f"Timeout: {args.timeout}s")
    print(f"CVEs:    {args.cve}")
    print("═" * 50)

    all_findings = {
        "meta": {
            "target": target,
            "port": port,
            "base_url": base_url,
            "scan_start": datetime.datetime.utcnow().isoformat() + "Z",
            "tool": "Deep CVE Validator",
        },
        "results": {},
    }

    verdicts = {}

    # ─── CVE-2024-53704 ────────────────────────────────────────────
    if args.cve in ("all", "2024-53704"):
        print()
        print("═" * 50)
        print("  CVE-2024-53704: SSLVPN Authentication Bypass")
        print("═" * 50)

        validator = CVE202453704Validator(
            target=target, port=port, timeout=args.timeout, verbose=args.verbose,
        )
        result = validator.run()
        all_findings["results"]["cve_2024_53704"] = result
        verdicts["CVE-2024-53704"] = result["verdict"]

    # ─── CVE-2021-20038 ────────────────────────────────────────────
    if args.cve in ("all", "2021-20038"):
        print()
        print("═" * 50)
        print("  CVE-2021-20038: Stack-based Buffer Overflow (RCE)")
        print("═" * 50)

        validator = CVE202120038Validator(
            target=target, port=port, timeout=args.timeout, verbose=args.verbose,
        )
        result = validator.run()
        all_findings["results"]["cve_2021_20038"] = result
        verdicts["CVE-2021-20038"] = result["verdict"]

    # ─── Summary ───────────────────────────────────────────────────
    all_findings["meta"]["scan_end"] = datetime.datetime.utcnow().isoformat() + "Z"

    print()
    print("═" * 50)
    print("  VALIDATION SUMMARY")
    print("═" * 50)
    for cve, verdict in verdicts.items():
        icon = {
            "CONFIRMED": "‼ ",
            "LIKELY VULNERABLE": "! ",
            "POSSIBLY VULNERABLE": "~ ",
            "NOT VULNERABLE": "✓ ",
            "LIKELY PATCHED": "✓ ",
            "INCONCLUSIVE": "? ",
        }.get(verdict, "? ")
        print(f"  {icon} {cve}: {verdict}")
    print("═" * 50)

    # ─── Reports ───────────────────────────────────────────────────
    os.makedirs(args.output_dir, exist_ok=True)
    timestamp = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")

    json_path = os.path.join(args.output_dir, f"cve_validation_{timestamp}.json")
    with open(json_path, "w") as f:
        json.dump(all_findings, f, indent=2, default=str)
    print(f"\n  JSON report: {json_path}")

    # Text report
    text_path = os.path.join(args.output_dir, f"cve_validation_{timestamp}.txt")
    with open(text_path, "w") as f:
        f.write("=" * 70 + "\n")
        f.write("  DEEP CVE VALIDATION REPORT\n")
        f.write("=" * 70 + "\n\n")
        f.write(f"  Target: {base_url}\n")
        f.write(f"  Date:   {all_findings['meta']['scan_start']}\n\n")

        for cve_key, cve_result in all_findings["results"].items():
            f.write("─" * 70 + "\n")
            f.write(f"  {cve_result.get('cve', cve_key)}\n")
            f.write(f"  Verdict:    {cve_result['verdict']}\n")
            f.write(f"  Confidence: {cve_result['confidence']}%\n")
            f.write("─" * 70 + "\n\n")

            f.write("  Evidence:\n")
            for i, ev in enumerate(cve_result.get("evidence", []), 1):
                f.write(f"    {i}. {ev}\n")
            f.write("\n")

            for issue in cve_result.get("issues", []):
                f.write(f"  [{issue['severity']}] {issue['title']}\n")
                f.write(f"  {issue.get('description', '')}\n\n")
                if issue.get("remediation"):
                    f.write(f"  Remediation:\n")
                    for line in issue["remediation"].split("\n"):
                        f.write(f"    {line}\n")
                f.write("\n")

        f.write("=" * 70 + "\n")
        f.write("  END OF REPORT\n")
        f.write("=" * 70 + "\n")

    print(f"  Text report: {text_path}")

    # Exit code
    has_critical = any(v in ("CONFIRMED", "LIKELY VULNERABLE") for v in verdicts.values())
    has_possible = any(v == "POSSIBLY VULNERABLE" for v in verdicts.values())

    if has_critical:
        sys.exit(2)
    elif has_possible:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
