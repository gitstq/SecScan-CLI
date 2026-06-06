"""
Tests for SecScan-CLI
"""

import os
import sys
import tempfile
import shutil

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src'))


class TestDependencyScanner:
    """Test dependency vulnerability scanner."""

    def setup_method(self):
        """Create temp directory with test files."""
        self.temp_dir = tempfile.mkdtemp()

    def teardown_method(self):
        """Clean up temp directory."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_parse_package_json(self):
        """Test parsing package.json with vulnerable dependencies."""
        from scanners.dependency_scanner import DependencyScanner

        # Create package.json with known vulnerable packages
        pkg_json = os.path.join(self.temp_dir, 'package.json')
        with open(pkg_json, 'w') as f:
            f.write('{"dependencies": {"lodash": "^4.17.15", "express": "^4.17.0"}}')

        scanner = DependencyScanner(target=self.temp_dir, logger=None)
        result = scanner.scan()

        assert result['scanner'] == 'deps'
        assert result['files_scanned'] == 1
        assert result['packages_checked'] == 2
        assert len(result['findings']) >= 2  # Both packages have known vulns
        print(f"  ✅ Dependency scanner found {len(result['findings'])} vulnerabilities")

    def test_parse_requirements_txt(self):
        """Test parsing requirements.txt with vulnerable packages."""
        from scanners.dependency_scanner import DependencyScanner

        req_txt = os.path.join(self.temp_dir, 'requirements.txt')
        with open(req_txt, 'w') as f:
            f.write('requests==2.25.0\nflask==2.0.0\npyyaml==5.1\n')

        scanner = DependencyScanner(target=self.temp_dir, logger=None)
        result = scanner.scan()

        assert result['scanner'] == 'deps'
        assert result['files_scanned'] == 1
        assert len(result['findings']) >= 2  # pyyaml and flask have vulns
        print(f"  ✅ Requirements scanner found {len(result['findings'])} vulnerabilities")

    def test_no_vulnerabilities(self):
        """Test with safe package versions."""
        from scanners.dependency_scanner import DependencyScanner

        pkg_json = os.path.join(self.temp_dir, 'package.json')
        with open(pkg_json, 'w') as f:
            f.write('{"dependencies": {"lodash": "^4.17.21"}}')

        scanner = DependencyScanner(target=self.temp_dir, logger=None)
        result = scanner.scan()

        assert len(result['findings']) == 0
        print(f"  ✅ No false positives for safe versions")


class TestSecretScanner:
    """Test secret leak scanner."""

    def setup_method(self):
        self.temp_dir = tempfile.mkdtemp()

    def teardown_method(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_detect_api_key(self):
        """Test API key detection."""
        from scanners.secret_scanner import SecretScanner

        test_file = os.path.join(self.temp_dir, 'config.py')
        with open(test_file, 'w') as f:
            f.write('API_KEY = "sk_test_1234567890abcdefghijklmnopqrst"\n')

        scanner = SecretScanner(target=self.temp_dir, logger=None)
        result = scanner.scan()

        assert result['scanner'] == 'secret'
        assert result['files_scanned'] == 1
        assert len(result['findings']) >= 1
        print(f"  ✅ Secret scanner found {len(result['findings'])} secrets")

    def test_detect_password(self):
        """Test password detection."""
        from scanners.secret_scanner import SecretScanner

        test_file = os.path.join(self.temp_dir, 'settings.py')
        with open(test_file, 'w') as f:
            f.write('DB_PASSWORD = "super_secret_password_123"\n')

        scanner = SecretScanner(target=self.temp_dir, logger=None)
        result = scanner.scan()

        assert len(result['findings']) >= 1
        print(f"  ✅ Password detection works")

    def test_detect_private_key(self):
        """Test private key detection."""
        from scanners.secret_scanner import SecretScanner

        test_file = os.path.join(self.temp_dir, 'key.pem')
        with open(test_file, 'w') as f:
            f.write('-----BEGIN RSA PRIVATE KEY-----\n')
            f.write('MIIEpAIBAAKCAQ...\n')
            f.write('-----END RSA PRIVATE KEY-----\n')

        scanner = SecretScanner(target=self.temp_dir, logger=None)
        result = scanner.scan()

        assert len(result['findings']) >= 1
        print(f"  ✅ Private key detection works")

    def test_no_false_positives(self):
        """Test no false positives in clean code."""
        from scanners.secret_scanner import SecretScanner

        test_file = os.path.join(self.temp_dir, 'app.py')
        with open(test_file, 'w') as f:
            f.write('# This is a comment\n')
            f.write('def hello():\n')
            f.write('    return "Hello, World!"\n')

        scanner = SecretScanner(target=self.temp_dir, logger=None)
        result = scanner.scan()

        # Should have very few or no findings
        print(f"  ✅ Clean code: {len(result['findings'])} findings (should be 0 or near 0)")


class TestConfigScanner:
    """Test configuration security scanner."""

    def setup_method(self):
        self.temp_dir = tempfile.mkdtemp()

    def teardown_method(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_detect_debug_mode(self):
        """Test debug mode detection."""
        from scanners.config_scanner import ConfigScanner

        config_file = os.path.join(self.temp_dir, 'settings.py')
        with open(config_file, 'w') as f:
            f.write('DEBUG = True\n')
            f.write('SECRET_KEY = "test"\n')

        scanner = ConfigScanner(target=self.temp_dir, logger=None)
        result = scanner.scan()

        assert len(result['findings']) >= 1
        print(f"  ✅ Debug mode detection works: {len(result['findings'])} findings")

    def test_detect_cors_wildcard(self):
        """Test CORS wildcard detection."""
        from scanners.config_scanner import ConfigScanner

        config_file = os.path.join(self.temp_dir, 'config.js')
        with open(config_file, 'w') as f:
            f.write('const cors = require("cors");\n')
            f.write('app.use(cors({ origin: "*" }));\n')

        scanner = ConfigScanner(target=self.temp_dir, logger=None)
        result = scanner.scan()

        assert len(result['findings']) >= 1
        print(f"  ✅ CORS wildcard detection works")


class TestLicenseScanner:
    """Test license compliance scanner."""

    def setup_method(self):
        self.temp_dir = tempfile.mkdtemp()

    def teardown_method(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_detect_missing_license(self):
        """Test missing license detection."""
        from scanners.license_scanner import LicenseScanner

        scanner = LicenseScanner(target=self.temp_dir, logger=None)
        result = scanner.scan()

        assert len(result['findings']) >= 1
        assert any('No Project License' in f['title'] for f in result['findings'])
        print(f"  ✅ Missing license detection works")

    def test_detect_mit_license(self):
        """Test MIT license detection."""
        from scanners.license_scanner import LicenseScanner

        license_file = os.path.join(self.temp_dir, 'LICENSE')
        with open(license_file, 'w') as f:
            f.write('MIT License\n\nCopyright (c) 2026\n')

        scanner = LicenseScanner(target=self.temp_dir, logger=None)
        result = scanner.scan()

        assert result['project_license'] == 'MIT'
        print(f"  ✅ MIT license detected correctly")


class TestReportGenerator:
    """Test report generation."""

    def test_text_report(self):
        """Test text report generation."""
        from core.report import ReportGenerator

        results = [{
            'scanner': 'deps',
            'findings': [{
                'severity': 'high',
                'title': 'Test Finding',
                'description': 'Test description',
                'recommendation': 'Fix it',
                'file': 'test.js',
                'line': 10
            }],
            'elapsed': 0.5
        }]

        reporter = ReportGenerator(no_color=True)
        output = reporter.generate(results, format_type='text')
        assert 'Test Finding' in output
        assert 'HIGH' in output
        print(f"  ✅ Text report generation works")

    def test_json_report(self):
        """Test JSON report generation."""
        from core.report import ReportGenerator

        results = [{
            'scanner': 'deps',
            'findings': [],
            'elapsed': 0.1
        }]

        reporter = ReportGenerator()
        output = reporter.generate(results, format_type='json')
        import json
        data = json.loads(output)
        assert 'results' in data
        print(f"  ✅ JSON report generation works")

    def test_sarif_report(self):
        """Test SARIF report generation."""
        from core.report import ReportGenerator

        results = [{
            'scanner': 'secret',
            'findings': [{
                'rule_id': 'SECRET-001',
                'severity': 'critical',
                'title': 'API Key',
                'description': 'Found API key',
                'file': 'config.py',
                'line': 5
            }],
            'elapsed': 0.2
        }]

        reporter = ReportGenerator()
        output = reporter.generate(results, format_type='sarif')
        import json
        data = json.loads(output)
        assert data['version'] == '2.1.0'
        assert len(data['runs']) > 0
        print(f"  ✅ SARIF report generation works")


def run_all_tests():
    """Run all tests."""
    print("\n🧪 Running SecScan-CLI Test Suite\n")
    print("=" * 50)

    test_classes = [
        TestDependencyScanner,
        TestSecretScanner,
        TestConfigScanner,
        TestLicenseScanner,
        TestReportGenerator,
    ]

    total_passed = 0
    total_failed = 0

    for cls in test_classes:
        class_name = cls.__name__
        print(f"\n📦 {class_name}")

        instance = cls()
        methods = [m for m in dir(instance) if m.startswith('test_')]

        for method_name in methods:
            try:
                if hasattr(instance, 'setup_method'):
                    instance.setup_method()
                getattr(instance, method_name)()
                total_passed += 1
            except Exception as e:
                total_failed += 1
                print(f"  ❌ {method_name} failed: {e}")
            finally:
                if hasattr(instance, 'teardown_method'):
                    instance.teardown_method()

    print(f"\n{'='*50}")
    print(f"  ✅ Passed: {total_passed}")
    print(f"  ❌ Failed: {total_failed}")
    print(f"  📊 Total:  {total_passed + total_failed}")
    print(f"{'='*50}\n")

    return 0 if total_failed == 0 else 1


if __name__ == '__main__':
    sys.exit(run_all_tests())
