# Contributing to SecScan-CLI

Thank you for your interest in contributing to SecScan-CLI! 🎉

## 📋 How to Contribute

### 🐛 Bug Reports
1. Check existing issues first
2. Create a new issue with:
   - Clear description of the bug
   - Steps to reproduce
   - Expected vs actual behavior
   - Environment info (OS, Python version)

### ✨ Feature Requests
1. Open an issue describing the feature
2. Explain the use case and expected behavior
3. We'll discuss and plan the implementation

### 🔧 Pull Requests
1. Fork the repository
2. Create a feature branch: `git checkout -b feat/your-feature`
3. Make your changes
4. Add tests for new functionality
5. Ensure all tests pass: `python -m pytest tests/`
6. Commit with conventional commits:
   - `feat: add new scanner`
   - `fix: resolve false positive in secret detection`
   - `docs: update README`
   - `refactor: improve scanner performance`
7. Push and create a Pull Request

### 📝 Code Style
- Follow PEP 8
- Add docstrings to new functions/classes
- Keep zero-dependency core principle

### 🧪 Adding New Rules
To add a new detection rule:
1. Add the pattern to the appropriate scanner
2. Add a test case in `tests/`
3. Update the scanner's rule count

## 📄 License
By contributing, you agree that your contributions will be licensed under the MIT License.
