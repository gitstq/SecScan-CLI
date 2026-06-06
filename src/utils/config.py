"""
Configuration Manager
"""

import os
import json
from typing import Dict, Any, Optional


DEFAULT_CONFIG = {
    'scan': {
        'max_file_size': 10485760,  # 10MB
        'follow_symlinks': False,
        'exclude_dirs': [
            'node_modules', '.git', '__pycache__', '.venv', 'venv',
            'dist', 'build', '.next', '.nuxt', 'target', 'vendor',
            '.mypy_cache', '.pytest_cache', '.tox', 'egg-info',
            'bower_components', '.idea', '.vscode', 'coverage'
        ],
        'exclude_extensions': [
            '.lock', '.log', '.pyc', '.pyo', '.so', '.dylib', '.dll',
            '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico',
            '.woff', '.woff2', '.ttf', '.eot', '.otf',
            '.zip', '.tar', '.gz', '.rar', '.7z',
            '.mp4', '.mp3', '.avi', '.mov', '.pdf',
            '.exe', '.bin', '.wasm'
        ]
    },
    'severity_threshold': 'low',
    'report_format': 'text',
    'license_policy': {
        'allowed': ['mit', 'apache-2.0', 'bsd-2-clause', 'bsd-3-clause', 'isc', '0bsd', 'unlicense', 'cc0-1.0'],
        'restricted': ['gpl-3.0', 'agpl-3.0', 'sspl-1.0', 'commons-clause', 'bsl-1.1'],
        'review_required': ['lgpl-2.1', 'lgpl-3.0', 'mpl-2.0', 'epl-1.0', 'epl-2.0', 'cddl-1.0']
    }
}


class Config:
    """Configuration manager for SecScan-CLI."""

    def __init__(self, config_path: Optional[str] = None):
        self.config = dict(DEFAULT_CONFIG)
        self._load_config(config_path)

    def _load_config(self, config_path: Optional[str] = None):
        """Load configuration from file."""
        if config_path and os.path.exists(config_path):
            try:
                with open(config_path, 'r', encoding='utf-8') as f:
                    user_config = json.load(f)
                self._merge_config(self.config, user_config)
            except (json.JSONDecodeError, IOError):
                pass
        else:
            # Try default locations
            default_paths = [
                os.path.expanduser('~/.secscan/config.json'),
                '.secscan.json',
                '.secscan/config.json'
            ]
            for path in default_paths:
                if os.path.exists(path):
                    try:
                        with open(path, 'r', encoding='utf-8') as f:
                            user_config = json.load(f)
                        self._merge_config(self.config, user_config)
                        break
                    except (json.JSONDecodeError, IOError):
                        continue

    def _merge_config(self, base: Dict, override: Dict):
        """Deep merge override config into base config."""
        for key, value in override.items():
            if key in base and isinstance(base[key], dict) and isinstance(value, dict):
                self._merge_config(base[key], value)
            else:
                base[key] = value

    def get(self, key: str, default=None) -> Any:
        """Get config value by dot-separated key."""
        keys = key.split('.')
        value = self.config
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        return value
