"""
License Compliance Scanner
Scans dependencies for license compliance issues
"""

import os
import re
import json
from typing import List, Dict, Any


# License risk classification
LICENSE_RISK = {
    'mit': {'risk': 'low', 'description': 'MIT License - Permissive, minimal restrictions'},
    'apache-2.0': {'risk': 'low', 'description': 'Apache 2.0 - Permissive with patent protection'},
    'bsd-2-clause': {'risk': 'low', 'description': 'BSD 2-Clause - Permissive'},
    'bsd-3-clause': {'risk': 'low', 'description': 'BSD 3-Clause - Permissive with non-endorsement clause'},
    'isc': {'risk': 'low', 'description': 'ISC License - Permissive'},
    '0bsd': {'risk': 'low', 'description': 'Zero-Clause BSD - Public domain equivalent'},
    'unlicense': {'risk': 'low', 'description': 'Unlicense - Public domain dedication'},
    'cc0-1.0': {'risk': 'low', 'description': 'CC0 - Public domain dedication'},
    'wtfpl': {'risk': 'low', 'description': 'WTFPL - Permissive'},
    'artistic-2.0': {'risk': 'low', 'description': 'Artistic License 2.0 - Permissive'},
    'lgpl-2.1': {'risk': 'medium', 'description': 'LGPL 2.1 - Weak copyleft, allows linking'},
    'lgpl-3.0': {'risk': 'medium', 'description': 'LGPL 3.0 - Weak copyleft with patent protection'},
    'epl-1.0': {'risk': 'medium', 'description': 'Eclipse Public License - Weak copyleft'},
    'epl-2.0': {'risk': 'medium', 'description': 'Eclipse Public License 2.0 - Weak copyleft'},
    'mpl-2.0': {'risk': 'medium', 'description': 'MPL 2.0 - File-level copyleft'},
    'cddl-1.0': {'risk': 'medium', 'description': 'CDDL 1.0 - Weak copyleft'},
    'cddl-1.1': {'risk': 'medium', 'description': 'CDDL 1.1 - Weak copyleft'},
    'gpl-2.0': {'risk': 'high', 'description': 'GPL 2.0 - Strong copyleft, requires source disclosure'},
    'gpl-3.0': {'risk': 'high', 'description': 'GPL 3.0 - Strong copyleft with patent protection'},
    'agpl-3.0': {'risk': 'high', 'description': 'AGPL 3.0 - Strong copyleft, network use triggers disclosure'},
    'gpl-2.0-only': {'risk': 'high', 'description': 'GPL 2.0 Only - Strong copyleft'},
    'gpl-3.0-only': {'risk': 'high', 'description': 'GPL 3.0 Only - Strong copyleft'},
    'agpl-3.0-only': {'risk': 'high', 'description': 'AGPL 3.0 Only - Strongest copyleft'},
    'bsl-1.1': {'risk': 'high', 'description': 'BSL 1.1 - Business Source License, non-compete clause'},
    'sspl-1.0': {'risk': 'high', 'description': 'SSPL - Server Side Public License, not OSI approved'},
    'commons-clause': {'risk': 'high', 'description': 'Commons Clause - Restricts commercial use'},
    'elastic-2.0': {'risk': 'high', 'description': 'Elastic License 2.0 - Restricted commercial use'},
    'unknown': {'risk': 'medium', 'description': 'Unknown license - Review required'},
    'proprietary': {'risk': 'high', 'description': 'Proprietary - No usage rights granted'},
}

# Common package-to-license mapping (lightweight, curated)
PACKAGE_LICENSES = {
    # npm
    'lodash': 'mit', 'express': 'mit', 'axios': 'mit', 'react': 'mit',
    'vue': 'mit', 'angular': 'mit', 'webpack': 'mit', 'babel': 'mit',
    'typescript': 'apache-2.0', 'eslint': 'mit', 'jest': 'mit',
    'next': 'mit', 'nuxt': 'mit', 'svelte': 'mit', 'vite': 'mit',
    'koa': 'mit', 'hapi': 'bsd-3-clause', 'mocha': 'mit', 'chai': 'mit',
    'socket.io': 'mit', 'moment': 'mit', 'date-fns': 'mit',
    'underscore': 'mit', 'jquery': 'mit', 'bootstrap': 'mit',
    'tailwindcss': 'mit', 'postcss': 'mit',
    'redux': 'mit', 'mobx': 'mit', 'rxjs': 'apache-2.0',
    'node-sass': 'mit', 'less': 'apache-2.0',
    'mongoose': 'mit', 'sequelize': 'mit', 'prisma': 'apache-2.0',
    'bcrypt': 'mit', 'jsonwebtoken': 'mit', 'passport': 'mit',
    'nodemailer': 'mit', 'sharp': 'apache-2.0', 'multer': 'mit',
    'dotenv': 'bsd-2-clause', 'cors': 'mit', 'helmet': 'mit',
    'compression': 'mit', 'morgan': 'mit', 'body-parser': 'mit',
    'cookie-parser': 'mit', 'express-session': 'mit',
    'pug': 'mit', 'ejs': 'apache-2.0', 'handlebars': 'mit',
    'sqlite3': 'mit', 'pg': 'mit', 'redis': 'mit',
    'bull': 'mit', 'agenda': 'mit', 'node-cron': 'isc',
    'winston': 'mit', 'pino': 'mit', 'bunyan': 'mit',
    'joi': 'bsd-3-clause', 'yup': 'mit', 'zod': 'mit',
    'openai': 'mit', 'langchain': 'mit', '@anthropic-ai/sdk': 'mit',
    # Python
    'requests': 'apache-2.0', 'flask': 'bsd-3-clause', 'django': 'bsd-3-clause',
    'fastapi': 'mit', 'numpy': 'bsd-3-clause', 'pandas': 'bsd-3-clause',
    'scipy': 'bsd-3-clause', 'scikit-learn': 'bsd-3-clause',
    'tensorflow': 'apache-2.0', 'pytorch': 'bsd-3-clause',
    'pillow': 'mit', 'opencv-python': 'mit',
    'sqlalchemy': 'mit', 'alembic': 'mit',
    'celery': 'bsd-3-clause', 'redis-py': 'mit',
    'pytest': 'mit', 'black': 'mit', 'flake8': 'mit',
    'mypy': 'mit', 'pylint': 'lgpl-2.1',
    'pyyaml': 'mit', 'toml': 'mit', 'click': 'bsd-3-clause',
    'rich': 'mit', 'typer': 'mit', 'httpx': 'bsd-3-clause',
    'aiohttp': 'apache-2.0', 'uvicorn': 'bsd-3-clause',
    'gunicorn': 'mit', 'uvloop': 'apache-2.0',
    'cryptography': 'apache-2.0', 'paramiko': 'lgpl-2.1',
    'boto3': 'apache-2.0', 'google-cloud-storage': 'apache-2.0',
    'langchain': 'mit', 'openai': 'mit',
    'anthropic': 'mit', 'huggingface-hub': 'apache-2.0',
}


class LicenseScanner:
    """Scans dependencies for license compliance issues."""

    name = "License Compliance Scanner"
    description = "Checks dependency licenses for compliance risks and policy violations"
    supported_files = ["package.json", "requirements.txt", "Pipfile", "pyproject.toml",
                         "Gemfile", "Cargo.toml", "go.mod", "LICENSE", "LICENSE.md"]

    def __init__(self, target: str, logger=None, ignore_patterns: List[str] = None):
        self.target = target
        self.logger = logger
        self.ignore_patterns = ignore_patterns or []
        self.rules = self._build_rules()

    def _build_rules(self) -> List[Dict[str, Any]]:
        """Build license rules."""
        rules = []
        for license_id, info in LICENSE_RISK.items():
            if info['risk'] in ('high', 'medium'):
                rules.append({
                    'rule_id': f"LICENSE-{license_id.upper()}",
                    'license': license_id,
                    'risk': info['risk'],
                    'title': f"{license_id.upper()} License Risk ({info['risk'].upper()})",
                    'description': info['description'],
                    'recommendation': self._get_recommendation(license_id, info['risk'])
                })
        return rules

    def _get_recommendation(self, license_id: str, risk: str) -> str:
        """Get recommendation for a license."""
        if risk == 'high':
            return f"Review {license_id} license carefully. Consider alternatives if your project is proprietary."
        elif risk == 'medium':
            return f"Review {license_id} license terms. Ensure compliance with copyleft requirements."
        return ""

    def scan(self) -> Dict[str, Any]:
        """Run license compliance scan."""
        findings = []
        packages_scanned = 0

        # Find and check project license
        project_license = self._detect_project_license()
        if not project_license:
            findings.append({
                'rule_id': 'LICENSE-PROJECT-001',
                'severity': 'medium',
                'title': 'No Project License Detected',
                'description': 'No LICENSE file was found in the project root.',
                'recommendation': 'Add a LICENSE file (e.g., MIT, Apache-2.0) to clarify usage rights.',
                'file': 'LICENSE',
                'line': 0
            })

        # Scan dependency files
        dep_files = self._find_dependency_files()

        for dep_file in dep_files:
            packages = self._parse_dependencies(dep_file)
            for pkg_name, pkg_version in packages:
                packages_scanned += 1
                license_info = self._get_license(pkg_name)

                if license_info['risk'] in ('high', 'medium'):
                    findings.append({
                        'rule_id': f"LICENSE-{pkg_name.upper()}",
                        'severity': license_info['risk'],
                        'title': f"{pkg_name}: {license_info['description']}",
                        'description': f"Package '{pkg_name}' uses {license_info['license']} license ({license_info['risk']} risk).",
                        'recommendation': self._get_recommendation(license_info['license'], license_info['risk']),
                        'file': dep_file,
                        'line': f"package: {pkg_name}@{pkg_version}",
                        'package': pkg_name,
                        'license': license_info['license']
                    })

        return {
            'scanner': 'license',
            'findings': findings,
            'packages_scanned': packages_scanned,
            'project_license': project_license
        }

    def _detect_project_license(self) -> str:
        """Detect project license from LICENSE file."""
        license_files = ['LICENSE', 'LICENSE.md', 'LICENSE.txt', 'LICENSE.rst',
                          'LICENCE', 'LICENCE.md', 'COPYING']

        for lf in license_files:
            license_path = os.path.join(self.target, lf)
            if os.path.exists(license_path):
                try:
                    with open(license_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read(500).lower()

                    if 'mit license' in content:
                        return 'MIT'
                    elif 'apache license' in content:
                        return 'Apache-2.0'
                    elif 'gnu general public' in content or 'gpl' in content:
                        if 'agpl' in content:
                            return 'AGPL-3.0'
                        elif 'version 3' in content:
                            return 'GPL-3.0'
                        return 'GPL-2.0'
                    elif 'bsd' in content:
                        return 'BSD-3-Clause'
                    elif 'isc license' in content:
                        return 'ISC'
                    elif 'creative commons' in content or 'cc0' in content:
                        return 'CC0-1.0'
                    elif 'unlicense' in content:
                        return 'Unlicense'
                    else:
                        return 'Unknown'
                except IOError:
                    pass

        # Check package.json for license field
        pkg_json = os.path.join(self.target, 'package.json')
        if os.path.exists(pkg_json):
            try:
                with open(pkg_json, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    if 'license' in data:
                        return str(data['license'])
            except (json.JSONDecodeError, IOError):
                pass

        # Check pyproject.toml for license
        pyproject = os.path.join(self.target, 'pyproject.toml')
        if os.path.exists(pyproject):
            try:
                with open(pyproject, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                match = re.search(r'license\s*=\s*["\'](.+?)["\']', content)
                if match:
                    return match.group(1)
            except IOError:
                pass

        return ''

    def _find_dependency_files(self) -> List[str]:
        """Find dependency files."""
        found = []
        for root, dirs, files in os.walk(self.target):
            dirs[:] = [d for d in dirs if d not in {
                'node_modules', '.git', '__pycache__', '.venv', 'venv',
                'dist', 'build', '.next', '.nuxt', 'target', 'vendor'
            }]

            for f in files:
                if f in self.supported_files:
                    full_path = os.path.join(root, f)
                    if not any(p in full_path for p in self.ignore_patterns):
                        found.append(full_path)
        return found

    def _parse_dependencies(self, filepath: str) -> List[tuple]:
        """Parse dependencies from file (simplified)."""
        basename = os.path.basename(filepath)
        packages = []

        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()

            if basename == 'package.json':
                import json
                data = json.loads(content)
                for section in ['dependencies', 'devDependencies']:
                    for name in data.get(section, {}):
                        packages.append((name.lower(), '0.0.0'))
            elif basename == 'requirements.txt':
                for line in content.splitlines():
                    line = line.strip()
                    if line and not line.startswith('#') and not line.startswith('-'):
                        match = re.match(r'^([a-zA-Z0-9_-]+)', line)
                        if match:
                            packages.append((match.group(1).lower(), '0.0.0'))
        except Exception:
            pass

        return packages

    def _get_license(self, pkg_name: str) -> Dict[str, str]:
        """Get license info for a package."""
        license_id = PACKAGE_LICENSES.get(pkg_name.lower(), 'unknown')
        info = LICENSE_RISK.get(license_id, LICENSE_RISK['unknown'])
        return {
            'license': license_id,
            'risk': info['risk'],
            'description': info['description']
        }
