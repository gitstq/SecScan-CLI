#!/usr/bin/env python3
"""
SecScan-CLI - Lightweight Terminal Multi-Dimensional Security Scanning Engine
轻量级终端多维度安全扫描引擎

Zero core dependencies, pure Python implementation.
Supports: Dependency vulnerability scan, Secret/credential leak detection,
Configuration security audit, License compliance check, Security scoring.
"""

import sys
import os

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'src'))

from core.cli import main

if __name__ == '__main__':
    sys.exit(main())
