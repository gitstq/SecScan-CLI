"""
Dependency Vulnerability Scanner
Scans dependency files (package.json, requirements.txt, etc.) for known vulnerable packages
"""

import os
import re
from typing import List, Dict, Any


# Known vulnerable package database (curated, lightweight)
VULNERABILITY_DB = {
    # npm packages
    "lodash": {
        "<4.17.21": {"severity": "high", "cve": "CVE-2021-23337", "title": "Command Injection in lodash",
                     "description": "Lodash versions before 4.17.21 are vulnerable to command injection.",
                     "recommendation": "Upgrade lodash to >=4.17.21"},
        "<4.17.12": {"severity": "critical", "cve": "CVE-2020-8203", "title": "Prototype Pollution in lodash",
                     "description": "Lodash versions before 4.17.12 are vulnerable to prototype pollution.",
                     "recommendation": "Upgrade lodash to >=4.17.21"},
    },
    "express": {
        "<4.18.0": {"severity": "high", "cve": "CVE-2022-24999", "title": "Open Redirect in express",
                     "description": "Express.js vulnerable to open redirect attacks.",
                     "recommendation": "Upgrade express to >=4.18.0"},
    },
    "axios": {
        "<1.3.0": {"severity": "high", "cve": "CVE-2023-45857", "title": "CSRF vulnerability in axios",
                     "description": "Axios is vulnerable to CSRF when configured with custom headers.",
                     "recommendation": "Upgrade axios to >=1.3.0"},
        "<0.22.0": {"severity": "critical", "cve": "CVE-2021-3749", "title": "Server-Side Request Forgery in axios",
                     "description": "Axios allows bypass of same-origin policy.",
                     "recommendation": "Upgrade axios to >=1.3.0"},
    },
    "minimist": {
        "<1.2.6": {"severity": "high", "cve": "CVE-2021-44906", "title": "Prototype Pollution in minimist",
                     "description": "Minimist is vulnerable to prototype pollution.",
                     "recommendation": "Upgrade minimist to >=1.2.6"},
    },
    "node-forge": {
        "<1.3.0": {"severity": "critical", "cve": "CVE-2022-29078", "title": "Prototype pollution in node-forge",
                     "description": "node-forge is vulnerable to prototype pollution via malicious JWS.",
                     "recommendation": "Upgrade node-forge to >=1.3.0"},
    },
    "json5": {
        "<2.2.2": {"severity": "high", "cve": "CVE-2022-46175", "title": "Prototype Pollution in json5",
                     "description": "json5 is vulnerable to prototype pollution.",
                     "recommendation": "Upgrade json5 to >=2.2.2"},
    },
    "semver": {
        "<7.5.2": {"severity": "high", "cve": "CVE-2022-25883", "title": "ReDoS in semver",
                     "description": "semver is vulnerable to regular expression denial of service.",
                     "recommendation": "Upgrade semver to >=7.5.2"},
    },
    "debug": {
        "<4.3.4": {"severity": "high", "cve": "CVE-2023-26136", "title": "ReDoS in debug",
                     "description": "debug module vulnerable to regular expression denial of service.",
                     "recommendation": "Upgrade debug to >=4.3.4"},
    },
    "path-to-regexp": {
        "<6.2.2": {"severity": "high", "cve": "CVE-2024-21503", "title": "ReDoS in path-to-regexp",
                     "description": "path-to-regexp vulnerable to regular expression denial of service.",
                     "recommendation": "Upgrade path-to-regexp to >=6.2.2 or >=8.0.0"},
    },
    # Python packages
    "requests": {
        "<2.28.0": {"severity": "medium", "cve": "CVE-2023-32681", "title": "Unintended leak of Proxy-Authorization header",
                     "description": "Requests can leak Proxy-Authorization headers.",
                     "recommendation": "Upgrade requests to >=2.31.0"},
        "<2.20.0": {"severity": "high", "cve": "CVE-2018-18074", "title": "Information disclosure in requests",
                     "description": "Requests can expose cookies to wrong domain.",
                     "recommendation": "Upgrade requests to >=2.31.0"},
    },
    "flask": {
        "<2.3.0": {"severity": "high", "cve": "CVE-2023-30861", "title": "Cookie overflow in Flask",
                     "description": "Flask vulnerable to cookie overflow leading to DoS.",
                     "recommendation": "Upgrade Flask to >=2.3.2"},
    },
    "pyyaml": {
        "<6.0": {"severity": "critical", "cve": "CVE-2020-14343", "title": "Arbitrary code execution in PyYAML",
                  "description": "PyYAML is vulnerable to arbitrary code execution via yaml.load().",
                  "recommendation": "Upgrade PyYAML to >=6.0 and use yaml.safe_load()"},
    },
    "pillow": {
        "<9.5.0": {"severity": "high", "cve": "CVE-2023-44271", "title": "Buffer overflow in Pillow",
                   "description": "Pillow has multiple buffer overflow vulnerabilities.",
                   "recommendation": "Upgrade Pillow to >=10.0.0"},
    },
    "django": {
        "<4.2.0": {"severity": "high", "cve": "CVE-2023-36053", "title": "DoS vulnerability in Django",
                   "description": "Django vulnerable to DoS via large TEXT fields.",
                   "recommendation": "Upgrade Django to >=4.2.7"},
    },
    "sqlalchemy": {
        "<2.0.0": {"severity": "medium", "cve": "CVE-2023-37276", "title": "SQL injection risk in SQLAlchemy",
                   "description": "SQLAlchemy versions may be vulnerable to SQL injection.",
                   "recommendation": "Upgrade SQLAlchemy to >=2.0.23"},
    },
    "urllib3": {
        "<2.0.0": {"severity": "medium", "cve": "CVE-2023-45803", "title": "ReDoS in urllib3",
                   "description": "urllib3 vulnerable to regular expression denial of service.",
                   "recommendation": "Upgrade urllib3 to >=2.0.7"},
    },
    "cryptography": {
        "<41.0.0": {"severity": "high", "cve": "CVE-2023-49083", "title": "Null byte issue in cryptography",
                    "description": "cryptography has a null byte handling issue.",
                    "recommendation": "Upgrade cryptography to >=41.0.6"},
    },
    "jinja2": {
        "<3.1.3": {"severity": "high", "cve": "CVE-2024-22195", "title": "ReDoS in Jinja2",
                   "description": "Jinja2 vulnerable to regular expression denial of service.",
                   "recommendation": "Upgrade Jinja2 to >=3.1.3"},
    },
}


class DependencyScanner:
    """Scans dependency files for known vulnerabilities."""

    name = "Dependency Vulnerability Scanner"
    description = "Scans package.json, requirements.txt, Pipfile, etc. for known vulnerable dependencies"
    supported_files = ["package.json", "requirements.txt", "Pipfile", "pyproject.toml",
                         "Gemfile", "Cargo.toml", "go.mod", "pom.xml", "build.gradle"]

    def __init__(self, target: str, logger=None, ignore_patterns: List[str] = None):
        self.target = target
        self.logger = logger
        self.ignore_patterns = ignore_patterns or []
        self.rules = self._build_rules()

    def _build_rules(self) -> List[Dict[str, Any]]:
        """Build rules from vulnerability database."""
        rules = []
        for pkg, versions in VULNERABILITY_DB.items():
            for ver_constraint, info in versions.items():
                rules.append({
                    'rule_id': f"DEPS-{info['cve']}",
                    'package': pkg,
                    'version_constraint': ver_constraint,
                    'severity': info['severity'],
                    'title': info['title'],
                    'description': info['description'],
                    'recommendation': info['recommendation'],
                    'cve': info['cve']
                })
        return rules

    def scan(self) -> Dict[str, Any]:
        """Run dependency scan."""
        findings = []

        # Find dependency files
        dep_files = self._find_dependency_files()

        if not dep_files:
            return {
                'scanner': 'deps',
                'findings': findings,
                'files_scanned': 0,
                'packages_checked': 0
            }

        for dep_file in dep_files:
            packages = self._parse_dependencies(dep_file)
            for pkg_name, pkg_version in packages:
                vulns = self._check_vulnerability(pkg_name, pkg_version)
                for vuln in vulns:
                    findings.append({
                        'rule_id': vuln['rule_id'],
                        'severity': vuln['severity'],
                        'title': vuln['title'],
                        'description': vuln['description'],
                        'recommendation': vuln['recommendation'],
                        'file': dep_file,
                        'line': f"package: {pkg_name}@{pkg_version}",
                        'package': pkg_name,
                        'version': pkg_version,
                        'cve': vuln['cve']
                    })

        return {
            'scanner': 'deps',
            'findings': findings,
            'files_scanned': len(dep_files),
            'packages_checked': sum(len(self._parse_dependencies(f)) for f in dep_files)
        }

    def _find_dependency_files(self) -> List[str]:
        """Find dependency files in target directory."""
        found = []
        for root, dirs, files in os.walk(self.target):
            # Skip common ignored directories
            dirs[:] = [d for d in dirs if d not in {
                'node_modules', '.git', '__pycache__', '.venv', 'venv',
                'env', '.env', 'dist', 'build', '.next', '.nuxt', 'target',
                '.mypy_cache', '.pytest_cache', '.tox', 'egg-info'
            }]

            for f in files:
                if f in self.supported_files:
                    full_path = os.path.join(root, f)
                    if not self._should_ignore(full_path):
                        found.append(full_path)
        return found

    def _should_ignore(self, path: str) -> bool:
        """Check if path should be ignored."""
        for pattern in self.ignore_patterns:
            if pattern in path:
                return True
        return False

    def _parse_dependencies(self, filepath: str) -> List[tuple]:
        """Parse dependencies from file."""
        basename = os.path.basename(filepath)
        packages = []

        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()

            if basename == 'package.json':
                packages = self._parse_package_json(content)
            elif basename == 'requirements.txt':
                packages = self._parse_requirements_txt(content)
            elif basename == 'pyproject.toml':
                packages = self._parse_pyproject_toml(content)
            elif basename == 'Pipfile':
                packages = self._parse_pipfile(content)
            elif basename == 'Gemfile':
                packages = self._parse_gemfile(content)
            elif basename == 'go.mod':
                packages = self._parse_go_mod(content)
            elif basename == 'Cargo.toml':
                packages = self._parse_cargo_toml(content)
            elif basename in ('pom.xml', 'build.gradle'):
                packages = self._parse_java_deps(content)
        except Exception:
            pass

        return packages

    def _parse_package_json(self, content: str) -> List[tuple]:
        """Parse package.json dependencies."""
        import json
        packages = []
        try:
            data = json.loads(content)
            for section in ['dependencies', 'devDependencies']:
                deps = data.get(section, {})
                for name, version in deps.items():
                    clean_ver = re.sub(r'^[\^~>=<]*', '', version)
                    packages.append((name.lower(), clean_ver))
        except (json.JSONDecodeError, TypeError):
            pass
        return packages

    def _parse_requirements_txt(self, content: str) -> List[tuple]:
        """Parse requirements.txt."""
        packages = []
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith('#') or line.startswith('-'):
                continue
            match = re.match(r'^([a-zA-Z0-9_-]+)\s*([><=!~]+)?\s*(.+)?', line)
            if match:
                name = match.group(1).lower()
                version = match.group(3) or '0.0.0'
                version = version.strip().split(',')[0].split(';')[0].strip()
                packages.append((name, version))
        return packages

    def _parse_pyproject_toml(self, content: str) -> List[tuple]:
        """Parse pyproject.toml dependencies (basic parsing)."""
        packages = []
        in_deps = False
        for line in content.splitlines():
            if re.match(r'^\s*\[project\.?(dependencies|dev-dependencies)?\]', line):
                in_deps = True
                continue
            if in_deps and line.strip().startswith('['):
                in_deps = False
                continue
            if in_deps:
                match = re.match(r'^\s*([a-zA-Z0-9_-]+)\s*([><=!~]+)?\s*(.+)?', line)
                if match:
                    name = match.group(1).lower()
                    version = match.group(3) or '0.0.0'
                    version = version.strip().strip('"\'').split(',')[0]
                    packages.append((name, version))
        return packages

    def _parse_pipfile(self, content: str) -> List[tuple]:
        """Parse Pipfile dependencies."""
        packages = []
        in_section = False
        for line in content.splitlines():
            if re.match(r'^\s*\[(packages|dev-packages)\]', line):
                in_section = True
                continue
            if in_section and line.strip().startswith('['):
                in_section = False
                continue
            if in_section:
                match = re.match(r'^\s*([a-zA-Z0-9_-]+)\s*=\s*["\'](.+?)["\']', line)
                if match:
                    packages.append((match.group(1).lower(), match.group(2)))
        return packages

    def _parse_gemfile(self, content: str) -> List[tuple]:
        """Parse Gemfile dependencies."""
        packages = []
        for line in content.splitlines():
            match = re.match(r'^\s*gem\s+["\']([a-zA-Z0-9_-]+)["\'](?:\s*,\s*["\']([~><=!].+?)["\'])?$', line)
            if match:
                packages.append((match.group(1).lower(), match.group(2) or '0.0.0'))
        return packages

    def _parse_go_mod(self, content: str) -> List[tuple]:
        """Parse go.mod dependencies."""
        packages = []
        in_require = False
        for line in content.splitlines():
            if line.strip() == 'require (':
                in_require = True
                continue
            if in_require and line.strip() == ')':
                in_require = False
                continue
            if in_require:
                parts = line.strip().split()
                if len(parts) >= 2:
                    name = parts[0].split('/')[-1].lower()
                    packages.append((name, parts[1]))
        return packages

    def _parse_cargo_toml(self, content: str) -> List[tuple]:
        """Parse Cargo.toml dependencies."""
        packages = []
        in_deps = False
        for line in content.splitlines():
            if re.match(r'^\s*\[dependencies\]', line):
                in_deps = True
                continue
            if in_deps and line.strip().startswith('['):
                in_deps = False
                continue
            if in_deps:
                match = re.match(r'^\s*([a-zA-Z0-9_-]+)\s*=\s*["\'](.+?)["\']', line)
                if match:
                    packages.append((match.group(1).lower(), match.group(2)))
        return packages

    def _parse_java_deps(self, content: str) -> List[tuple]:
        """Parse Java dependency files (basic)."""
        packages = []
        # Match Maven/Gradle dependency patterns
        pattern = r'(?:groupId|group)["\']?\s*[=:]\s*["\']([a-zA-Z0-9_.-]+)["\']'
        for match in re.finditer(pattern, content):
            name = match.group(1).split('.')[-1].lower()
            packages.append((name, '0.0.0'))
        return packages

    def _check_vulnerability(self, pkg_name: str, pkg_version: str) -> List[Dict]:
        """Check if a package version is vulnerable."""
        vulns = []
        pkg_name = pkg_name.lower()

        if pkg_name not in VULNERABILITY_DB:
            return vulns

        pkg_vulns = VULNERABILITY_DB[pkg_name]
        for ver_constraint, info in pkg_vulns.items():
            if self._version_matches(pkg_version, ver_constraint):
                vulns.append({
                    'rule_id': f"DEPS-{info['cve']}",
                    'severity': info['severity'],
                    'title': info['title'],
                    'description': info['description'],
                    'recommendation': info['recommendation'],
                    'cve': info['cve']
                })

        return vulns

    def _version_matches(self, version: str, constraint: str) -> bool:
        """Check if version matches constraint (e.g., '<4.17.21')."""
        try:
            op, target_ver = constraint[0], constraint[1:]
            v_parts = [int(x) for x in version.split('.')[:3]]
            t_parts = [int(x) for x in target_ver.split('.')[:3]]

            # Pad to same length
            while len(v_parts) < 3:
                v_parts.append(0)
            while len(t_parts) < 3:
                t_parts.append(0)

            if op == '<':
                return v_parts < t_parts
            elif op == '<=':
                return v_parts <= t_parts
            elif op == '>':
                return v_parts > t_parts
            elif op == '>=':
                return v_parts >= t_parts
            elif op == '==':
                return v_parts == t_parts
        except (ValueError, IndexError):
            return False
        return False
