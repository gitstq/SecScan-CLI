"""
Configuration Security Audit Scanner
Audits configuration files for security misconfigurations
"""

import os
import re
from typing import List, Dict, Any


# Configuration security rules
CONFIG_RULES = [
    # .env files
    {
        'pattern': r'\.env',
        'file_pattern': True,
        'severity': 'medium',
        'title': '.env File Detected',
        'description': 'An .env file was found. Ensure it is in .gitignore.',
        'recommendation': 'Add .env to .gitignore and use .env.example for documentation.',
        'rule_id': 'CONFIG-001'
    },
    # Debug mode enabled
    {
        'pattern': r'(?:DEBUG|debug)\s*[:=]\s*[Tt]rue',
        'severity': 'high',
        'title': 'Debug Mode Enabled in Configuration',
        'description': 'Debug mode is enabled, which may expose sensitive information in production.',
        'recommendation': 'Disable debug mode in production environments.',
        'rule_id': 'CONFIG-002'
    },
    # CORS wildcard
    {
        'pattern': r'(?:Access-Control-Allow-Origin|cors|CORS|origin)\s*[:=]\s*["\']?\*["\']?',
        'severity': 'high',
        'title': 'CORS Wildcard Origin Configured',
        'description': 'CORS is configured to allow all origins (*), which is a security risk.',
        'recommendation': 'Restrict CORS to specific trusted domains.',
        'rule_id': 'CONFIG-003'
    },
    # Insecure SSL/TLS
    {
        'pattern': r'(?:ssl|tls|https|verify)\s*[:=]\s*[Ff]alse',
        'severity': 'high',
        'title': 'SSL/TLS Verification Disabled',
        'description': 'SSL/TLS certificate verification is disabled.',
        'recommendation': 'Enable SSL/TLS verification in production.',
        'rule_id': 'CONFIG-004'
    },
    # Weak cipher
    {
        'pattern': r'(?:cipher|CIPHER)\s*[:=]\s*["\']?(?:DES|RC4|MD5|NULL|EXPORT)["\']?',
        'severity': 'high',
        'title': 'Weak Cipher Suite Configured',
        'description': 'A weak cipher suite is configured.',
        'recommendation': 'Use modern cipher suites like AES-GCM or ChaCha20.',
        'rule_id': 'CONFIG-005'
    },
    # Default credentials
    {
        'pattern': r'(?:admin|root|user|test)\s*[:=]\s*["\']?(?:admin|root|password|123456|test|default)["\']?',
        'severity': 'critical',
        'title': 'Default Credentials Detected',
        'description': 'Default or weak credentials found in configuration.',
        'recommendation': 'Change default credentials immediately.',
        'rule_id': 'CONFIG-006'
    },
    # Exposed admin panel
    {
        'pattern': r'(?:admin|management|console)\s*(?:path|route|url)\s*[:=]\s*["\']?/(?:admin|manage)',
        'severity': 'medium',
        'title': 'Exposed Admin Panel Path',
        'description': 'An admin panel path is configured with a predictable URL.',
        'recommendation': 'Use a non-obvious admin path and add authentication.',
        'rule_id': 'CONFIG-007'
    },
    # Sensitive headers missing
    {
        'pattern': r'(?:Content-Security-Policy|X-Frame-Options|X-Content-Type-Options)\s*[:=]\s*["\']?(?:none|false|disabled)["\']?',
        'severity': 'medium',
        'title': 'Security Header Disabled',
        'description': 'A security header is explicitly disabled.',
        'recommendation': 'Enable security headers for production.',
        'rule_id': 'CONFIG-008'
    },
    # Session config issues
    {
        'pattern': r'(?:SESSION|session|cookie)\s*.*(?:httponly|httpOnly|secure)\s*[:=]\s*[Ff]alse',
        'severity': 'high',
        'title': 'Insecure Session/Cookie Configuration',
        'description': 'HttpOnly or Secure flag is disabled for sessions/cookies.',
        'recommendation': 'Enable HttpOnly and Secure flags for all cookies.',
        'rule_id': 'CONFIG-009'
    },
    # Allow all IPs
    {
        'pattern': r'(?:ALLOWED_HOSTS|allowed_hosts|host|hosts)\s*[:=]\s*["\']?\*["\']?\s*(?:$|,|\])',
        'severity': 'medium',
        'title': 'Host Configuration Allows All',
        'description': 'Host configuration allows all hosts, potential SSRF risk.',
        'recommendation': 'Restrict allowed hosts to specific domains.',
        'rule_id': 'CONFIG-010'
    },
    # Logging sensitive data
    {
        'pattern': r'(?:LOG|log|logger)\s*.*(?:password|secret|token|key|credential)',
        'severity': 'medium',
        'title': 'Potential Sensitive Data Logging',
        'description': 'Logging configuration may log sensitive data.',
        'recommendation': 'Ensure sensitive data is filtered from logs.',
        'rule_id': 'CONFIG-011'
    },
    # No rate limiting
    {
        'pattern': r'(?:rate[_-]?limit|throttle)\s*[:=]\s*["\']?(?:none|false|disabled|0|unlimited|inf)["\']?',
        'severity': 'medium',
        'title': 'Rate Limiting Disabled',
        'description': 'Rate limiting is disabled, which may allow abuse.',
        'recommendation': 'Enable rate limiting for public endpoints.',
        'rule_id': 'CONFIG-012'
    },
    # Insecure JWT config
    {
        'pattern': r'(?:JWT|jwt)\s*.*(?:algorithm|alg)\s*[:=]\s*["\']?none["\']?',
        'severity': 'critical',
        'title': 'JWT Algorithm Set to None',
        'description': 'JWT algorithm is set to "none", which bypasses signature verification.',
        'recommendation': 'Use strong algorithms like RS256 or ES256.',
        'rule_id': 'CONFIG-013'
    },
    # File upload without restrictions
    {
        'pattern': r'(?:UPLOAD|upload)\s*.*(?:allowed|extension|type)\s*[:=]\s*["\']?\*["\']?',
        'severity': 'high',
        'title': 'Unrestricted File Upload',
        'description': 'File upload allows all types, potential malware upload risk.',
        'recommendation': 'Restrict file upload to specific safe types.',
        'rule_id': 'CONFIG-014'
    },
    # Missing .gitignore entries
    {
        'pattern': r'(?:\.env|\.key|\.pem|\.p12|secret|credential)',
        'file_pattern': True,
        'severity': 'medium',
        'title': 'Sensitive File May Not Be Gitignored',
        'description': 'A potentially sensitive file exists. Verify it is in .gitignore.',
        'recommendation': 'Ensure sensitive files are listed in .gitignore.',
        'rule_id': 'CONFIG-015'
    },
]

# Configuration files to scan
CONFIG_FILES = {
    '.env', '.env.local', '.env.production', '.env.development',
    'config.py', 'settings.py', 'config.yaml', 'config.yml', 'config.json',
    'config.toml', 'app.config', 'application.properties', 'application.yml',
    'application.conf', 'docker-compose.yml', 'docker-compose.yaml',
    'nginx.conf', 'apache.conf', '.htaccess', 'security.conf',
    'wsgi.py', 'gunicorn.conf.py', 'supervisord.conf',
    'tsconfig.json', 'webpack.config.js', 'vite.config.js',
    '.eslintrc', '.prettierrc', 'jest.config.js',
    'Dockerfile', '.dockerignore',
}


class ConfigScanner:
    """Scans configuration files for security misconfigurations."""

    name = "Configuration Security Audit Scanner"
    description = "Audits configuration files for security misconfigurations and best practice violations"
    supported_files = list(CONFIG_FILES)

    def __init__(self, target: str, logger=None, ignore_patterns: List[str] = None):
        self.target = target
        self.logger = logger
        self.ignore_patterns = ignore_patterns or []
        self.rules = CONFIG_RULES

    def scan(self) -> Dict[str, Any]:
        """Run configuration audit."""
        findings = []
        files_scanned = 0

        # Check for .gitignore presence
        gitignore_path = os.path.join(self.target, '.gitignore')
        has_gitignore = os.path.exists(gitignore_path)
        gitignore_entries = set()

        if has_gitignore:
            try:
                with open(gitignore_path, 'r', encoding='utf-8', errors='ignore') as f:
                    gitignore_entries = {line.strip().lstrip('!') for line in f if line.strip() and not line.startswith('#')}
            except IOError:
                pass

        # Scan for config files
        for root, dirs, files in os.walk(self.target):
            dirs[:] = [d for d in dirs if d not in {
                'node_modules', '.git', '__pycache__', '.venv', 'venv',
                'dist', 'build', '.next', '.nuxt', 'target', 'vendor'
            }]

            for filename in files:
                filepath = os.path.join(root, filename)

                if self._should_skip(filepath):
                    continue

                # Check if it's a config file
                basename = os.path.basename(filepath)
                rel_path = os.path.relpath(filepath, self.target)

                if basename in CONFIG_FILES or self._is_config_file(filepath):
                    try:
                        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read()

                        file_findings = self._scan_content(content, filepath)
                        findings.extend(file_findings)
                        files_scanned += 1

                        # Check .env files are gitignored
                        if basename.startswith('.env') and basename != '.env.example':
                            if '.env' not in gitignore_entries and basename not in gitignore_entries:
                                findings.append({
                                    'rule_id': 'CONFIG-GITIGNORE-001',
                                    'severity': 'medium',
                                    'title': f'.env File Not in .gitignore',
                                    'description': f'{basename} exists but is not listed in .gitignore.',
                                    'recommendation': 'Add .env* to .gitignore (except .env.example).',
                                    'file': filepath,
                                    'line': 0
                                })
                    except (IOError, OSError):
                        continue

        return {
            'scanner': 'config',
            'findings': findings,
            'files_scanned': files_scanned
        }

    def _should_skip(self, filepath: str) -> bool:
        """Check if file should be skipped."""
        for pattern in self.ignore_patterns:
            if pattern in filepath:
                return True
        return False

    def _is_config_file(self, filepath: str) -> bool:
        """Check if file looks like a config file."""
        basename = os.path.basename(filepath)
        config_indicators = ['config', 'setting', 'conf', 'env', 'docker', 'security']
        return any(ind in basename.lower() for ind in config_indicators)

    def _scan_content(self, content: str, filepath: str) -> List[Dict[str, Any]]:
        """Scan configuration content for security issues."""
        findings = []
        lines = content.splitlines()

        for line_num, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith('#'):
                continue

            for rule in self.rules:
                if rule.get('file_pattern'):
                    continue

                try:
                    match = re.search(rule['pattern'], line, re.IGNORECASE)
                    if match:
                        findings.append({
                            'rule_id': rule['rule_id'],
                            'severity': rule['severity'],
                            'title': rule['title'],
                            'description': rule['description'],
                            'recommendation': rule['recommendation'],
                            'file': filepath,
                            'line': line_num
                        })
                except re.error:
                    continue

        return findings
