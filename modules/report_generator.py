"""
Report generator for SonicWall audit findings.

Outputs:
- JSON report (machine-readable, for automation pipelines)
- Text report (human-readable, for stakeholders)
"""

import json
import os
import datetime
from pathlib import Path


SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


class ReportGenerator:
    """Generate audit reports from collected findings."""

    def __init__(self, findings: dict, output_dir: str = "reports"):
        self.findings = findings
        self.output_dir = output_dir
        self.timestamp = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")

        os.makedirs(output_dir, exist_ok=True)

    def write_json(self) -> str:
        """Write findings as a JSON report."""
        filename = f"sonicwall_audit_{self.timestamp}.json"
        filepath = os.path.join(self.output_dir, filename)

        with open(filepath, "w") as f:
            json.dump(self.findings, f, indent=2, default=str)

        return filepath

    def write_text(self) -> str:
        """Write findings as a human-readable text report."""
        filename = f"sonicwall_audit_{self.timestamp}.txt"
        filepath = os.path.join(self.output_dir, filename)

        lines = []
        meta = self.findings.get("meta", {})

        # Header
        lines.append("=" * 70)
        lines.append("  SONICWALL SECURITY AUDIT REPORT")
        lines.append("=" * 70)
        lines.append("")
        lines.append(f"  Target:     {meta.get('base_url', 'N/A')}")
        lines.append(f"  Scan Start: {meta.get('scan_start', 'N/A')}")
        lines.append(f"  Scan End:   {meta.get('scan_end', 'N/A')}")
        lines.append(f"  Modules:    {', '.join(meta.get('modules_run', []))}")
        lines.append("")

        # Summary counts
        all_issues = []
        for mod_key, mod_results in self.findings.get("results", {}).items():
            for issue in mod_results.get("issues", []):
                issue["_module"] = mod_key
                all_issues.append(issue)

        # Sort by severity
        all_issues.sort(key=lambda x: SEVERITY_ORDER.get(x.get("severity", "INFO"), 99))

        counts = {}
        for issue in all_issues:
            sev = issue.get("severity", "INFO")
            counts[sev] = counts.get(sev, 0) + 1

        lines.append("─" * 70)
        lines.append("  EXECUTIVE SUMMARY")
        lines.append("─" * 70)
        lines.append(f"  Total Findings: {len(all_issues)}")
        lines.append("")
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            count = counts.get(sev, 0)
            if count > 0:
                bar = "█" * min(count, 30)
                lines.append(f"  {sev:10s}  {count:3d}  {bar}")
        lines.append("")

        # Risk rating
        critical = counts.get("CRITICAL", 0)
        high = counts.get("HIGH", 0)
        if critical > 0:
            risk = "CRITICAL — Immediate action required"
        elif high > 0:
            risk = "HIGH — Urgent remediation needed"
        elif counts.get("MEDIUM", 0) > 0:
            risk = "MEDIUM — Remediation recommended"
        else:
            risk = "LOW — Minor improvements suggested"

        lines.append(f"  Overall Risk: {risk}")
        lines.append("")

        # Detailed findings by severity
        lines.append("─" * 70)
        lines.append("  DETAILED FINDINGS")
        lines.append("─" * 70)

        finding_num = 0
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            sev_issues = [i for i in all_issues if i.get("severity") == sev]
            if not sev_issues:
                continue

            lines.append("")
            lines.append(f"  ┌─ {sev} ({len(sev_issues)} findings)")
            lines.append(f"  │")

            for issue in sev_issues:
                finding_num += 1
                lines.append(f"  ├── [{finding_num}] {issue.get('title', 'Untitled')}")
                lines.append(f"  │   Module: {issue.get('_module', 'unknown')}")

                if issue.get("cve"):
                    lines.append(f"  │   CVE: {issue['cve']}")
                if issue.get("cvss"):
                    lines.append(f"  │   CVSS: {issue['cvss']}")

                desc = issue.get("description", "")
                if desc:
                    # Word-wrap description
                    for desc_line in self._wrap(desc, 60):
                        lines.append(f"  │   {desc_line}")

                evidence = issue.get("evidence", "")
                if evidence:
                    lines.append(f"  │")
                    lines.append(f"  │   Evidence:")
                    for ev_line in evidence.split("\n"):
                        lines.append(f"  │     {ev_line[:80]}")

                remediation = issue.get("remediation", "")
                if remediation:
                    lines.append(f"  │")
                    lines.append(f"  │   Remediation:")
                    for rem_line in self._wrap(remediation, 58):
                        lines.append(f"  │     {rem_line}")

                lines.append(f"  │")

            lines.append(f"  └─")

        # Footer
        lines.append("")
        lines.append("=" * 70)
        lines.append("  END OF REPORT")
        lines.append(f"  Generated: {datetime.datetime.utcnow().isoformat()}Z")
        lines.append("=" * 70)
        lines.append("")

        with open(filepath, "w") as f:
            f.write("\n".join(lines))

        return filepath

    @staticmethod
    def _wrap(text: str, width: int) -> list:
        """Simple word-wrap."""
        words = text.split()
        lines = []
        current = ""
        for word in words:
            if len(current) + len(word) + 1 > width:
                if current:
                    lines.append(current)
                current = word
            else:
                current = f"{current} {word}" if current else word
        if current:
            lines.append(current)
        return lines or [""]
