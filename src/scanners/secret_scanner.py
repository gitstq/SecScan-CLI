"""
Secret/Credential Leak Scanner
Detects hardcoded secrets, API keys, passwords, tokens in source code
"""

import os
import re
from typing import List, Dict, Any


# Secret detection patterns
SECRET_PATTERNS = [
    # Generic API Keys
    {
        'pattern': r'(?:api[_-]?key|apikey)\s*[:=]\s*["\']([a-zA-Z0-9_\-]{20,})["\']',
        'severity': 'high',
        'title': 'Hardcoded API Key',
        'description': 'A hardcoded API key was detected in the source code.',
        'recommendation': 'Move API keys to environment variables or a secrets manager.',
        'rule_id': 'SECRET-001'
    },
    # AWS Access Key
    {
        'pattern': r'(?:AKIA|ASIA)[A-Z0-9]{16}',
        'severity': 'critical',
        'title': 'AWS Access Key ID',
        'description': 'An AWS Access Key ID was found. This is a critical security risk.',
        'recommendation': 'Immediately rotate the key and move to IAM roles or environment variables.',
        'rule_id': 'SECRET-002'
    },
    # AWS Secret Key
    {
        'pattern': r'aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*["\']([A-Za-z0-9/+=]{40})["\']',
        'severity': 'critical',
        'title': 'AWS Secret Access Key',
        'description': 'An AWS Secret Access Key was found. This is a critical security risk.',
        'recommendation': 'Immediately rotate the key and use IAM roles instead.',
        'rule_id': 'SECRET-003'
    },
    # Generic Secret/Password
    {
        'pattern': r'(?:password|passwd|pwd)\s*[:=]\s*["\']([^\s"\']{8,})["\']',
        'severity': 'critical',
        'title': 'Hardcoded Password',
        'description': 'A hardcoded password was detected in the source code.',
        'recommendation': 'Use environment variables, secrets managers, or encrypted config files.',
        'rule_id': 'SECRET-004'
    },
    # Private Key
    {
        'pattern': r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',
        'severity': 'critical',
        'title': 'Private Key Detected',
        'description': 'A private key file content was found in the source code.',
        'recommendation': 'Remove the private key and store it securely outside the repository.',
        'rule_id': 'SECRET-005'
    },
    # GitHub Token
    {
        'pattern': r'(?:github[_-]?token|gh[_-]?token|ghp_[a-zA-Z0-9]{36,}|gho_[a-zA-Z0-9]{36,}|ghu_[a-zA-Z0-9]{36,}|ghs_[a-zA-Z0-9]{36,})',
        'severity': 'critical',
        'title': 'GitHub Token Detected',
        'description': 'A GitHub personal access token or OAuth token was found.',
        'recommendation': 'Revoke the token immediately and use GitHub Secrets for CI/CD.',
        'rule_id': 'SECRET-006'
    },
    # Slack Token
    {
        'pattern': r'xox[baprs]-[a-zA-Z0-9-]{10,}',
        'severity': 'high',
        'title': 'Slack Token Detected',
        'description': 'A Slack API token was found in the source code.',
        'recommendation': 'Revoke the token and use environment variables.',
        'rule_id': 'SECRET-007'
    },
    # Google API Key
    {
        'pattern': r'AIza[0-9A-Za-z_-]{35}',
        'severity': 'high',
        'title': 'Google API Key Detected',
        'description': 'A Google API key was found in the source code.',
        'recommendation': 'Restrict the API key and move to environment variables.',
        'rule_id': 'SECRET-008'
    },
    # JWT Secret
    {
        'pattern': r'(?:jwt[_-]?secret|jwt[_-]?key)\s*[:=]\s*["\']([^\s"\']{16,})["\']',
        'severity': 'high',
        'title': 'Hardcoded JWT Secret',
        'description': 'A hardcoded JWT secret was detected.',
        'recommendation': 'Generate a strong random secret and store in environment variables.',
        'rule_id': 'SECRET-009'
    },
    # Database Connection String
    {
        'pattern': r'(?:mongodb|postgres|mysql|redis|amqp)://[^\s"\':]+:[^\s"\']+@[^\s"\']+',
        'severity': 'critical',
        'title': 'Database Connection String with Credentials',
        'description': 'A database connection string with embedded credentials was found.',
        'recommendation': 'Use environment variables for database credentials.',
        'rule_id': 'SECRET-010'
    },
    # SendGrid API Key
    {
        'pattern': r'SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}',
        'severity': 'high',
        'title': 'SendGrid API Key Detected',
        'description': 'A SendGrid API key was found in the source code.',
        'recommendation': 'Revoke the key and use environment variables.',
        'rule_id': 'SECRET-011'
    },
    # Stripe API Key
    {
        'pattern': r'(?:sk|pk)_(?:test|live)_[a-zA-Z0-9]{24,}',
        'severity': 'high',
        'title': 'Stripe API Key Detected',
        'description': 'A Stripe API key was found in the source code.',
        'recommendation': 'Move the key to environment variables or Stripe dashboard.',
        'rule_id': 'SECRET-012'
    },
    # Twilio Auth Token
    {
        'pattern': r'[a-f0-9]{32}',
        'severity': 'low',
        'title': 'Potential Auth Token (Hex String)',
        'description': 'A long hex string that could be an auth token was detected.',
        'recommendation': 'Review and move to environment variables if it is a secret.',
        'rule_id': 'SECRET-013'
    },
    # Auth Bearer Token
    {
        'pattern': r'(?:Authorization|Bearer)\s*[:=]\s*["\']?(?:Bearer\s+)?[a-zA-Z0-9._\-]{20,}',
        'severity': 'high',
        'title': 'Hardcoded Authorization Token',
        'description': 'A hardcoded authorization/bearer token was detected.',
        'recommendation': 'Move the token to environment variables.',
        'rule_id': 'SECRET-014'
    },
    # Firebase URL with credentials
    {
        'pattern': r'firebaseio\.com.*["\'].*:[a-zA-Z0-9_-]+@',
        'severity': 'high',
        'title': 'Firebase URL with Credentials',
        'description': 'A Firebase URL with embedded credentials was found.',
        'recommendation': 'Use Firebase Admin SDK with service account credentials.',
        'rule_id': 'SECRET-015'
    },
    # Heroku API Key
    {
        'pattern': r'heroku[_-]?api[_-]?key\s*[:=]\s*["\']([a-f0-9]{40})["\']',
        'severity': 'high',
        'title': 'Heroku API Key Detected',
        'description': 'A Heroku API key was found in the source code.',
        'recommendation': 'Move the key to environment variables.',
        'rule_id': 'SECRET-016'
    },
]

# File extensions to scan for secrets
SECRET_SCAN_EXTENSIONS = {
    '.py', '.js', '.ts', '.jsx', '.tsx', '.java', '.go', '.rs', '.rb', '.php',
    '.c', '.cpp', '.h', '.hpp', '.cs', '.swift', '.kt', '.scala', '.sh', '.bash',
    '.yml', '.yaml', '.json', '.toml', '.ini', '.cfg', '.conf', '.env',
    '.html', '.htm', '.xml', '.sql', '.r', '.lua', '.pl', '.ex', '.exs',
    '.vue', '.svelte', '.dart', '.groovy', '.gradle',
    '.pem', '.key', '.p12', '.pfx', '.jks', '.cert', '.crt', '.ca-bundle'
}

# Files to always skip
SECRET_SKIP_FILES = {
    'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'composer.lock',
    '.gitignore', 'LICENSE', 'LICENSE.md', '.gitmodules',
    '*.min.js', '*.min.css', '*.map', '*.svg'
}


class SecretScanner:
    """Scans source code for hardcoded secrets and credentials."""

    name = "Secret/Credential Leak Scanner"
    description = "Detects hardcoded API keys, passwords, tokens, private keys, and other credentials"
    supported_files = list(SECRET_SCAN_EXTENSIONS)

    def __init__(self, target: str, logger=None, ignore_patterns: List[str] = None):
        self.target = target
        self.logger = logger
        self.ignore_patterns = ignore_patterns or []
        self.rules = SECRET_PATTERNS

    def scan(self) -> Dict[str, Any]:
        """Run secret scan."""
        findings = []
        files_scanned = 0

        for root, dirs, files in os.walk(self.target):
            # Skip common ignored directories
            dirs[:] = [d for d in dirs if d not in {
                'node_modules', '.git', '__pycache__', '.venv', 'venv',
                'env', '.env', 'dist', 'build', '.next', '.nuxt', 'target',
                '.mypy_cache', '.pytest_cache', '.tox', 'egg-info', 'vendor',
                'bower_components', '.idea', '.vscode', 'coverage', '.coverage'
            }]

            for filename in files:
                filepath = os.path.join(root, filename)

                if self._should_skip(filepath):
                    continue

                try:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()

                    file_findings = self._scan_content(content, filepath)
                    findings.extend(file_findings)
                    files_scanned += 1
                except (IOError, OSError):
                    continue

        return {
            'scanner': 'secret',
            'findings': findings,
            'files_scanned': files_scanned
        }

    def _should_skip(self, filepath: str) -> bool:
        """Check if file should be skipped."""
        basename = os.path.basename(filepath)

        # Check skip list
        if basename in SECRET_SKIP_FILES:
            return True

        # Check extensions
        _, ext = os.path.splitext(filepath)
        if ext not in SECRET_SCAN_EXTENSIONS:
            return True

        # Check ignore patterns
        for pattern in self.ignore_patterns:
            if pattern in filepath:
                return True

        # Skip binary-like files
        if basename.endswith(('.lock', '.log', '.pyc', '.pyo', '.so', '.dylib', '.dll')):
            return True

        return False

    def _scan_content(self, content: str, filepath: str) -> List[Dict[str, Any]]:
        """Scan file content for secrets."""
        findings = []
        lines = content.splitlines()

        for line_num, line in enumerate(lines, 1):
            # Skip comment lines (reduce false positives)
            stripped = line.strip()

            for rule in self.rules:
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
                            'line': line_num,
                            'matched_content': self._redact(match.group(0))
                        })
                except re.error:
                    continue

        return findings

    def _redact(self, content: str) -> str:
        """Redact sensitive content for safe display."""
        if len(content) <= 8:
            return '***REDACTED***'
        return content[:4] + '***REDACTED***' + content[-4:]
