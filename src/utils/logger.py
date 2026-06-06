"""
Logger - Colored terminal output utility
"""

import sys


class Logger:
    """Lightweight colored terminal logger."""

    COLORS = {
        'reset': '\033[0m',
        'bold': '\033[1m',
        'dim': '\033[2m',
        'red': '\033[91m',
        'green': '\033[92m',
        'yellow': '\033[93m',
        'blue': '\033[94m',
        'magenta': '\033[95m',
        'cyan': '\033[96m',
        'white': '\033[97m',
    }

    def __init__(self, no_color: bool = False):
        self.no_color = no_color

    def _color(self, text: str, color: str) -> str:
        """Apply color to text."""
        if self.no_color:
            return text
        return f"{self.COLORS.get(color, '')}{text}{self.COLORS['reset']}"

    def banner(self):
        """Print tool banner."""
        print(self._color("""
╔══════════════════════════════════════════════════════════╗
║                                                          ║
║   🛡️  SecScan-CLI v1.0.0                                ║
║   Lightweight Terminal Multi-Dimensional Security Engine  ║
║   轻量级终端多维度安全扫描引擎                              ║
║                                                          ║
╚══════════════════════════════════════════════════════════╝
""", 'cyan'))

    def info(self, msg: str):
        """Print info message."""
        print(self._color(f"  ℹ️  {msg}", 'blue'))

    def success(self, msg: str):
        """Print success message."""
        print(self._color(f"  ✅ {msg}", 'green'))

    def warning(self, msg: str):
        """Print warning message."""
        print(self._color(f"  ⚠️  {msg}", 'yellow'))

    def error(self, msg: str):
        """Print error message."""
        print(self._color(f"  ❌ {msg}", 'red'), file=sys.stderr)

    def debug(self, msg: str):
        """Print debug message."""
        print(self._color(f"  🔍 {msg}", 'dim'))
