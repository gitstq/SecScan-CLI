"""
CLI Entry Point - Command-line interface for SecScan-CLI
"""

import argparse
import sys
import os

from core.engine import SecurityEngine
from core.report import ReportGenerator
from utils.logger import Logger
from utils.config import Config

VERSION = "1.0.0"


def create_parser():
    """Create argument parser with all subcommands."""
    parser = argparse.ArgumentParser(
        prog="secscan",
        description="🛡️ SecScan-CLI - Lightweight Terminal Multi-Dimensional Security Scanning Engine\n"
                    "    轻量级终端多维度安全扫描引擎",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  secscan scan ./my-project              Scan all dimensions
  secscan scan ./my-project --type deps  Scan dependencies only
  secscan scan ./my-project --type secret --type config
  secscan scan ./my-project --format json --output report.json
  secscan scan ./my-project --severity high,critical
  secscan audit ./my-project             Full security audit with scoring
  secscan list                           List supported scanners
  secscan version                        Show version info
"""
    )

    parser.add_argument('--version', action='version', version=f'SecScan-CLI v{VERSION}')

    subparsers = parser.add_subparsers(dest='command', help='Available commands')

    # scan command
    scan_parser = subparsers.add_parser('scan', help='🔍 Run security scan on target directory')
    scan_parser.add_argument('target', help='Target directory or file to scan')
    scan_parser.add_argument('--type', '-t', dest='scan_types', nargs='+',
                              choices=['deps', 'secret', 'config', 'license', 'all'],
                              default=['all'],
                              help='Scan type(s) to run (default: all)')
    scan_parser.add_argument('--format', '-f', choices=['text', 'json', 'markdown', 'sarif'],
                              default='text', help='Output format (default: text)')
    scan_parser.add_argument('--output', '-o', help='Output file path (default: stdout)')
    scan_parser.add_argument('--severity', '-s', nargs='+',
                              choices=['low', 'medium', 'high', 'critical'],
                              help='Filter by severity level')
    scan_parser.add_argument('--ignore', '-i', nargs='+', default=[],
                              help='Patterns to ignore (glob patterns)')
    scan_parser.add_argument('--no-color', action='store_true', help='Disable colored output')
    scan_parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')
    scan_parser.add_argument('--quiet', '-q', action='store_true', help='Quiet mode, only show results')

    # audit command
    audit_parser = subparsers.add_parser('audit', help='📊 Run full security audit with scoring')
    audit_parser.add_argument('target', help='Target directory to audit')
    audit_parser.add_argument('--format', '-f', choices=['text', 'json', 'markdown'],
                              default='text', help='Output format (default: text)')
    audit_parser.add_argument('--output', '-o', help='Output file path')
    audit_parser.add_argument('--no-color', action='store_true', help='Disable colored output')

    # list command
    list_parser = subparsers.add_parser('list', help='📋 List supported scanners and rules')
    list_parser.add_argument('--type', choices=['deps', 'secret', 'config', 'license'],
                              help='List scanners for specific type')

    return parser


def main():
    """Main entry point."""
    parser = create_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return 0

    logger = Logger(no_color=getattr(args, 'no_color', False))
    config = Config()

    try:
        if args.command == 'scan':
            return cmd_scan(args, logger, config)
        elif args.command == 'audit':
            return cmd_audit(args, logger, config)
        elif args.command == 'list':
            return cmd_list(args, logger)
        else:
            parser.print_help()
            return 0
    except KeyboardInterrupt:
        logger.info("\n⏹ Scan interrupted by user.")
        return 130
    except Exception as e:
        logger.error(f"❌ Fatal error: {e}")
        if getattr(args, 'verbose', False):
            import traceback
            traceback.print_exc()
        return 1


def cmd_scan(args, logger, config):
    """Execute scan command."""
    target = os.path.abspath(args.target)
    if not os.path.exists(target):
        logger.error(f"❌ Target not found: {target}")
        return 1

    if not args.quiet:
        logger.banner()
        logger.info(f"🎯 Scanning: {target}")
        logger.info(f"📂 Scan types: {', '.join(args.scan_types)}")

    engine = SecurityEngine(
        target=target,
        scan_types=args.scan_types,
        ignore_patterns=args.ignore,
        verbose=args.verbose,
        logger=logger,
        config=config
    )

    results = engine.run()

    # Filter by severity if specified
    if args.severity:
        severity_set = set(args.severity)
        for r in results:
            r['findings'] = [f for f in r['findings'] if f.get('severity') in severity_set]

    reporter = ReportGenerator(no_color=args.no_color)
    output = reporter.generate(results, format_type=args.format)

    if args.output:
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(output)
        logger.success(f"📄 Report saved to: {args.output}")
    else:
        print(output)

    # Exit code based on findings
    total_findings = sum(len(r.get('findings', [])) for r in results)
    critical_count = sum(
        1 for r in results
        for f in r.get('findings', [])
        if f.get('severity') == 'critical'
    )

    if not args.quiet:
        logger.info(f"\n{'='*60}")
        logger.info(f"✅ Scan complete: {total_findings} findings ({critical_count} critical)")

    return 1 if critical_count > 0 else 0


def cmd_audit(args, logger, config):
    """Execute audit command with security scoring."""
    target = os.path.abspath(args.target)
    if not os.path.exists(target):
        logger.error(f"❌ Target not found: {target}")
        return 1

    logger.banner()
    logger.info(f"📊 Auditing: {target}")

    engine = SecurityEngine(
        target=target,
        scan_types=['deps', 'secret', 'config', 'license'],
        ignore_patterns=[],
        verbose=True,
        logger=logger,
        config=config
    )

    results = engine.run()
    reporter = ReportGenerator(no_color=args.no_color)
    output = reporter.generate_audit(results, format_type=args.format)

    if args.output:
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(output)
        logger.success(f"📄 Audit report saved to: {args.output}")
    else:
        print(output)

    return 0


def cmd_list(args, logger):
    """List supported scanners."""
    from scanners.dependency_scanner import DependencyScanner
    from scanners.secret_scanner import SecretScanner
    from scanners.config_scanner import ConfigScanner
    from scanners.license_scanner import LicenseScanner

    scanners_map = {
        'deps': DependencyScanner,
        'secret': SecretScanner,
        'config': ConfigScanner,
        'license': LicenseScanner,
    }

    if args.type:
        scanners_map = {args.type: scanners_map[args.type]}

    print("\n🛡️  SecScan-CLI Supported Scanners\n")
    print(f"{'='*60}")

    for name, scanner_cls in scanners_map.items():
        scanner = scanner_cls(target='.', logger=logger)
        print(f"\n📦 Scanner: {scanner.name}")
        print(f"   Description: {scanner.description}")
        print(f"   Supported files: {', '.join(scanner.supported_files)}")
        print(f"   Rules count: {len(scanner.rules)}")
        print(f"   Severity levels: {', '.join(set(r.get('severity', 'N/A') for r in scanner.rules))}")

    print(f"\n{'='*60}\n")
    return 0
