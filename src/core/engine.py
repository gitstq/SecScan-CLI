"""
Security Engine - Orchestrates all scanners and manages scan lifecycle
"""

import os
import time
from typing import List, Dict, Any, Optional


class SecurityEngine:
    """Main scanning engine that orchestrates all security scanners."""

    def __init__(self, target: str, scan_types: List[str], ignore_patterns: List[str],
                 verbose: bool, logger, config):
        self.target = target
        self.scan_types = scan_types
        self.ignore_patterns = ignore_patterns
        self.verbose = verbose
        self.logger = logger
        self.config = config
        self.results: List[Dict[str, Any]] = []

    def run(self) -> List[Dict[str, Any]]:
        """Run all enabled scanners and return combined results."""
        start_time = time.time()
        self.results = []

        # Determine which scanners to run
        scanners_to_run = []
        if 'all' in self.scan_types or 'deps' in self.scan_types:
            scanners_to_run.append(('deps', self._run_dependency_scan))
        if 'all' in self.scan_types or 'secret' in self.scan_types:
            scanners_to_run.append(('secret', self._run_secret_scan))
        if 'all' in self.scan_types or 'config' in self.scan_types:
            scanners_to_run.append(('config', self._run_config_scan))
        if 'all' in self.scan_types or 'license' in self.scan_types:
            scanners_to_run.append(('license', self._run_license_scan))

        for scan_type, scan_func in scanners_to_run:
            scan_start = time.time()
            if self.verbose:
                self.logger.info(f"  ⏳ Running {scan_type} scanner...")

            try:
                result = scan_func()
                elapsed = time.time() - scan_start
                result['elapsed'] = round(elapsed, 3)
                self.results.append(result)

                if self.verbose:
                    count = len(result.get('findings', []))
                    status = "✅" if count == 0 else "⚠️"
                    self.logger.info(f"  {status} {scan_type}: {count} findings ({elapsed:.2f}s)")
            except Exception as e:
                self.logger.error(f"  ❌ {scan_type} scanner failed: {e}")
                self.results.append({
                    'scanner': scan_type,
                    'findings': [],
                    'error': str(e),
                    'elapsed': round(time.time() - scan_start, 3)
                })

        total_time = time.time() - start_time
        # Add summary
        summary = self._build_summary(total_time)
        self.results.append(summary)

        return self.results

    def _run_dependency_scan(self) -> Dict[str, Any]:
        """Run dependency vulnerability scanner."""
        from scanners.dependency_scanner import DependencyScanner
        scanner = DependencyScanner(target=self.target, logger=self.logger,
                                      ignore_patterns=self.ignore_patterns)
        return scanner.scan()

    def _run_secret_scan(self) -> Dict[str, Any]:
        """Run secret/credential leak scanner."""
        from scanners.secret_scanner import SecretScanner
        scanner = SecretScanner(target=self.target, logger=self.logger,
                                 ignore_patterns=self.ignore_patterns)
        return scanner.scan()

    def _run_config_scan(self) -> Dict[str, Any]:
        """Run configuration security audit scanner."""
        from scanners.config_scanner import ConfigScanner
        scanner = ConfigScanner(target=self.target, logger=self.logger,
                                 ignore_patterns=self.ignore_patterns)
        return scanner.scan()

    def _run_license_scan(self) -> Dict[str, Any]:
        """Run license compliance scanner."""
        from scanners.license_scanner import LicenseScanner
        scanner = LicenseScanner(target=self.target, logger=self.logger,
                                  ignore_patterns=self.ignore_patterns)
        return scanner.scan()

    def _build_summary(self, total_time: float) -> Dict[str, Any]:
        """Build scan summary."""
        total_findings = sum(len(r.get('findings', [])) for r in self.results)
        severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}

        for r in self.results:
            for f in r.get('findings', []):
                sev = f.get('severity', 'low')
                if sev in severity_counts:
                    severity_counts[sev] += 1

        score = self._calculate_score(severity_counts)

        return {
            'scanner': '__summary__',
            'findings': [],
            'total_findings': total_findings,
            'severity_counts': severity_counts,
            'security_score': score,
            'total_time': round(total_time, 3),
            'target': self.target
        }

    def _calculate_score(self, severity_counts: Dict[str, int]) -> int:
        """Calculate security score (0-100). Higher is better."""
        score = 100
        score -= severity_counts['critical'] * 20
        score -= severity_counts['high'] * 10
        score -= severity_counts['medium'] * 3
        score -= severity_counts['low'] * 1
        return max(0, min(100, score))
