"""
Report Generator - Generate reports in multiple formats
"""

import json
from typing import List, Dict, Any
from datetime import datetime


class ReportGenerator:
    """Generate security scan reports in multiple formats."""

    def __init__(self, no_color: bool = False):
        self.no_color = no_color

    def generate(self, results: List[Dict[str, Any]], format_type: str = 'text') -> str:
        """Generate report in specified format."""
        generators = {
            'text': self._generate_text,
            'json': self._generate_json,
            'markdown': self._generate_markdown,
            'sarif': self._generate_sarif,
        }
        generator = generators.get(format_type, self._generate_text)
        return generator(results)

    def generate_audit(self, results: List[Dict[str, Any]], format_type: str = 'text') -> str:
        """Generate audit report with scoring."""
        generators = {
            'text': self._generate_audit_text,
            'json': self._generate_audit_json,
            'markdown': self._generate_audit_markdown,
        }
        generator = generators.get(format_type, self._generate_audit_text)
        return generator(results)

    def _generate_text(self, results: List[Dict[str, Any]]) -> str:
        """Generate plain text report."""
        lines = []
        lines.append("")
        lines.append("🛡️  SecScan-CLI Security Scan Report")
        lines.append(f"   Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"{'='*60}")

        summary = None
        for result in results:
            if result.get('scanner') == '__summary__':
                summary = result
                continue

            scanner_name = result.get('scanner', 'unknown')
            findings = result.get('findings', [])
            elapsed = result.get('elapsed', 0)

            lines.append(f"\n📦 [{scanner_name.upper()}] Scanner Results")
            lines.append(f"   Findings: {len(findings)} | Time: {elapsed:.2f}s")
            lines.append(f"   {'-'*50}")

            if not findings:
                lines.append(f"   ✅ No issues found")
                continue

            for i, finding in enumerate(findings, 1):
                severity = finding.get('severity', 'low')
                icon = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🟢'}.get(severity, '⚪')
                lines.append(f"   {icon} [{severity.upper()}] #{i}: {finding.get('title', 'Unknown')}")
                lines.append(f"      📍 File: {finding.get('file', 'N/A')}")
                if finding.get('line'):
                    lines.append(f"      📝 Line: {finding.get('line')}")
                lines.append(f"      💡 {finding.get('description', 'No description')}")
                if finding.get('recommendation'):
                    lines.append(f"      🔧 Fix: {finding.get('recommendation')}")
                lines.append("")

        if summary:
            lines.append(f"\n{'='*60}")
            lines.append(f"📊 SCAN SUMMARY")
            lines.append(f"{'='*60}")
            sc = summary.get('severity_counts', {})
            score = summary.get('security_score', 100)
            total = summary.get('total_findings', 0)
            lines.append(f"   🔴 Critical: {sc.get('critical', 0)}")
            lines.append(f"   🟠 High:     {sc.get('high', 0)}")
            lines.append(f"   🟡 Medium:   {sc.get('medium', 0)}")
            lines.append(f"   🟢 Low:      {sc.get('low', 0)}")
            lines.append(f"   📊 Total:    {total}")
            score_icon = "🟢" if score >= 80 else "🟡" if score >= 60 else "🟠" if score >= 40 else "🔴"
            lines.append(f"   {score_icon} Security Score: {score}/100")
            lines.append(f"   ⏱️  Total Time: {summary.get('total_time', 0):.2f}s")
            lines.append(f"{'='*60}")

        lines.append("")
        return '\n'.join(lines)

    def _generate_json(self, results: List[Dict[str, Any]]) -> str:
        """Generate JSON report."""
        report = {
            'tool': 'SecScan-CLI',
            'version': '1.0.0',
            'generated_at': datetime.now().isoformat(),
            'results': []
        }

        summary = None
        for result in results:
            if result.get('scanner') == '__summary__':
                summary = result
                continue
            report['results'].append(result)

        if summary:
            report['summary'] = {
                'total_findings': summary.get('total_findings', 0),
                'severity_counts': summary.get('severity_counts', {}),
                'security_score': summary.get('security_score', 100),
                'total_time': summary.get('total_time', 0),
                'target': summary.get('target', '')
            }

        return json.dumps(report, indent=2, ensure_ascii=False, default=str)

    def _generate_markdown(self, results: List[Dict[str, Any]]) -> str:
        """Generate Markdown report."""
        lines = []
        lines.append("# 🛡️ SecScan-CLI Security Scan Report")
        lines.append(f"\n> Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

        summary = None
        for result in results:
            if result.get('scanner') == '__summary__':
                summary = result
                continue

            scanner_name = result.get('scanner', 'unknown')
            findings = result.get('findings', [])

            lines.append(f"## 📦 {scanner_name.upper()}")
            lines.append(f"**Findings:** {len(findings)}\n")

            if not findings:
                lines.append("✅ No issues found.\n")
                continue

            for i, finding in enumerate(findings, 1):
                severity = finding.get('severity', 'low')
                lines.append(f"### {i}. [{severity.upper()}] {finding.get('title', 'Unknown')}")
                lines.append(f"- **File:** `{finding.get('file', 'N/A')}`")
                if finding.get('line'):
                    lines.append(f"- **Line:** {finding.get('line')}")
                lines.append(f"- **Description:** {finding.get('description', 'No description')}")
                if finding.get('recommendation'):
                    lines.append(f"- **Fix:** {finding.get('recommendation')}")
                lines.append("")

        if summary:
            sc = summary.get('severity_counts', {})
            score = summary.get('security_score', 100)
            lines.append("## 📊 Summary")
            lines.append(f"| Severity | Count |")
            lines.append(f"|----------|-------|")
            lines.append(f"| 🔴 Critical | {sc.get('critical', 0)} |")
            lines.append(f"| 🟠 High | {sc.get('high', 0)} |")
            lines.append(f"| 🟡 Medium | {sc.get('medium', 0)} |")
            lines.append(f"| 🟢 Low | {sc.get('low', 0)} |")
            lines.append(f"\n**Security Score:** {score}/100")
            lines.append(f"**Total Time:** {summary.get('total_time', 0):.2f}s")

        lines.append("")
        return '\n'.join(lines)

    def _generate_sarif(self, results: List[Dict[str, Any]]) -> str:
        """Generate SARIF (Static Analysis Results Interchange Format) report."""
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": []
        }

        run = {
            "tool": {
                "driver": {
                    "name": "SecScan-CLI",
                    "version": "1.0.0",
                    "informationUri": "https://github.com/gitstq/SecScan-CLI"
                }
            },
            "results": []
        }

        for result in results:
            for finding in result.get('findings', []):
                sarif_result = {
                    "ruleId": finding.get('rule_id', 'unknown'),
                    "level": {
                        'critical': 'error',
                        'high': 'error',
                        'medium': 'warning',
                        'low': 'note'
                    }.get(finding.get('severity', 'low'), 'note'),
                    "message": {
                        "text": finding.get('description', '')
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": finding.get('file', '')
                                },
                                "region": {
                                    "startLine": finding.get('line', 1)
                                } if finding.get('line') else {}
                            }
                        }
                    ]
                }
                run["results"].append(sarif_result)

        sarif["runs"].append(run)
        return json.dumps(sarif, indent=2, ensure_ascii=False)

    def _generate_audit_text(self, results: List[Dict[str, Any]]) -> str:
        """Generate audit text report with security scoring."""
        lines = []
        lines.append("")
        lines.append("📊 SecScan-CLI Security Audit Report")
        lines.append(f"   Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"{'='*60}")

        summary = None
        for result in results:
            if result.get('scanner') == '__summary__':
                summary = result
                continue

            scanner_name = result.get('scanner', 'unknown')
            findings = result.get('findings', [])

            lines.append(f"\n{'─'*60}")
            lines.append(f"📦 {scanner_name.upper()} AUDIT")
            lines.append(f"{'─'*60}")

            if not findings:
                lines.append("   ✅ PASS - No issues found")
                continue

            severity_groups = {}
            for f in findings:
                sev = f.get('severity', 'low')
                if sev not in severity_groups:
                    severity_groups[sev] = []
                severity_groups[sev].append(f)

            for sev in ['critical', 'high', 'medium', 'low']:
                if sev in severity_groups:
                    icon = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🟢'}[sev]
                    lines.append(f"\n   {icon} {sev.upper()} ({len(severity_groups[sev])}):")
                    for f in severity_groups[sev]:
                        lines.append(f"      • {f.get('title', 'Unknown')} - {f.get('file', 'N/A')}")

        if summary:
            score = summary.get('security_score', 100)
            sc = summary.get('severity_counts', {})
            total = summary.get('total_findings', 0)

            lines.append(f"\n{'='*60}")
            lines.append(f"📊 SECURITY SCORECARD")
            lines.append(f"{'='*60}")

            # Score bar
            bar_len = 30
            filled = int(bar_len * score / 100)
            bar = '█' * filled + '░' * (bar_len - filled)
            lines.append(f"\n   [{bar}] {score}/100")

            if score >= 90:
                grade = "A+ 🌟"
            elif score >= 80:
                grade = "A ✅"
            elif score >= 70:
                grade = "B 🟢"
            elif score >= 60:
                grade = "C 🟡"
            elif score >= 40:
                grade = "D 🟠"
            else:
                grade = "F 🔴"

            lines.append(f"   Grade: {grade}")
            lines.append(f"\n   Findings Breakdown:")
            lines.append(f"   🔴 Critical: {sc.get('critical', 0)}  (-20 pts each)")
            lines.append(f"   🟠 High:     {sc.get('high', 0)}  (-10 pts each)")
            lines.append(f"   🟡 Medium:   {sc.get('medium', 0)}  (-3 pts each)")
            lines.append(f"   🟢 Low:      {sc.get('low', 0)}  (-1 pt each)")
            lines.append(f"   📊 Total:    {total}")
            lines.append(f"\n   ⏱️  Audit Time: {summary.get('total_time', 0):.2f}s")
            lines.append(f"{'='*60}")

        lines.append("")
        return '\n'.join(lines)

    def _generate_audit_json(self, results: List[Dict[str, Any]]) -> str:
        """Generate audit JSON report."""
        return self._generate_json(results)

    def _generate_audit_markdown(self, results: List[Dict[str, Any]]) -> str:
        """Generate audit Markdown report."""
        return self._generate_markdown(results)
