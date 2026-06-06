<div align="center">

# 🛡️ SecScan-CLI

**Lightweight Terminal Multi-Dimensional Security Scanning Engine**
**轻量级终端多维度安全扫描引擎**

[![MIT License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.7+](https://img.shields.io/badge/Python-3.7%2B-green.svg)](https://python.org)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero_Core-brightgreen.svg)]()
[![Cross-Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)]()

**[English](#english) · [简体中文](#简体中文) · [繁體中文](#繁體中文)**

</div>

---

<a id="english"></a>

## 🎉 About

**SecScan-CLI** is a lightweight, zero-core-dependency terminal security scanning engine. It provides comprehensive multi-dimensional security analysis for your projects — from dependency vulnerabilities and credential leaks to configuration audits and license compliance.

### 💡 Why SecScan-CLI?

- **Zero core dependencies** — Pure Python, no npm/pip install required to run
- **4-in-1 scanning** — Dependencies, Secrets, Config, License in one tool
- **Multi-format output** — Text, JSON, Markdown, SARIF (GitHub Actions compatible)
- **Security scoring** — Get an instant 0-100 security score for your project
- **Cross-platform** — Works on Windows, macOS, and Linux
- **CI/CD ready** — SARIF output integrates with GitHub Code Scanning

### 🔥 Differentiation

Unlike heavy tools like Trivy or Snyk, SecScan-CLI is designed for **instant, zero-setup security checks**. No Docker, no database, no cloud account needed — just run and get results.

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| 🔍 **Dependency Vulnerability Scan** | Scans `package.json`, `requirements.txt`, `Pipfile`, `pyproject.toml`, `Gemfile`, `Cargo.toml`, `go.mod`, `pom.xml` for known CVEs |
| 🔑 **Secret/Credential Leak Detection** | Detects hardcoded API keys, passwords, tokens, private keys, AWS credentials, GitHub tokens, database URIs, and more |
| ⚙️ **Configuration Security Audit** | Audits config files for debug mode, CORS misconfigurations, disabled SSL, default credentials, insecure sessions, JWT issues |
| 📄 **License Compliance Check** | Checks dependency licenses against risk policies (MIT/Apache/BSD = low, GPL/AGPL = high) |
| 📊 **Security Scoring** | Calculates a 0-100 security score based on finding severity |
| 📋 **Multi-Format Reports** | Text, JSON, Markdown, SARIF output formats |
| 🎯 **Severity Filtering** | Filter results by critical, high, medium, low severity |
| 🚀 **CI/CD Integration** | Non-zero exit code on critical findings, SARIF for GitHub Actions |

---

## 🚀 Quick Start

### Requirements

- **Python 3.7+** (no other dependencies needed)

### Installation

```bash
# Clone the repository
git clone https://github.com/gitstq/SecScan-CLI.git
cd SecScan-CLI

# Run directly — no install needed!
python secscan.py scan /path/to/your/project
```

### Basic Usage

```bash
# Scan all dimensions
python secscan.py scan ./my-project

# Scan specific types
python secscan.py scan ./my-project --type deps --type secret

# Output as JSON
python secscan.py scan ./my-project --format json --output report.json

# Filter by severity
python secscan.py scan ./my-project --severity high --severity critical

# Full security audit with scoring
python secscan.py audit ./my-project

# List all supported scanners
python secscan.py list
```

---

## 📖 Detailed Guide

### Scan Commands

```bash
# Full scan (all 4 dimensions)
python secscan.py scan <target> [options]

# Security audit with scoring
python secscan.py audit <target> [options]

# List scanners and rules
python secscan.py list [--type deps|secret|config|license]
```

### Output Formats

| Format | Flag | Use Case |
|--------|------|----------|
| **Text** | `--format text` (default) | Terminal display, quick review |
| **JSON** | `--format json` | CI/CD pipelines, programmatic processing |
| **Markdown** | `--format markdown` | Documentation, issue tracking |
| **SARIF** | `--format sarif` | GitHub Code Scanning integration |

### Options

| Option | Description |
|--------|-------------|
| `-t, --type` | Scan type: `deps`, `secret`, `config`, `license`, `all` |
| `-f, --format` | Output format: `text`, `json`, `markdown`, `sarif` |
| `-o, --output` | Write report to file |
| `-s, --severity` | Filter by severity: `low`, `medium`, `high`, `critical` |
| `-i, --ignore` | Ignore patterns (glob) |
| `--no-color` | Disable colored output |
| `-v, --verbose` | Verbose output |
| `-q, --quiet` | Quiet mode |

### CI/CD Integration (GitHub Actions)

```yaml
name: Security Scan
on: [push, pull_request]
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run SecScan-CLI
        run: |
          python secscan.py scan . --format sarif --output results.sarif --quiet
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

---

## 💡 Design Philosophy & Roadmap

### Design Principles

1. **Zero Dependencies Core** — Pure Python, no external packages required
2. **Instant Results** — Scan completes in seconds, not minutes
3. **Actionable Output** — Every finding includes description + fix recommendation
4. **Privacy First** — All scanning happens locally, no data sent externally

### Roadmap

- [ ] **v1.1** — Incremental scanning mode, ignore file support (`.secscanignore`)
- [ ] **v1.2** — Custom rule definitions, plugin system
- [ ] **v1.3** — SBOM generation, dependency graph visualization
- [ ] **v2.0** — Real-time file watching mode, IDE plugin support

---

## 🤝 Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

1. Fork the repository
2. Create a feature branch (`git checkout -b feat/your-feature`)
3. Commit with conventional commits
4. Open a Pull Request

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

<div align="center">

**Made with 🛡️ by SecScan-CLI Contributors**

</div>

---

<a id="简体中文"></a>

# 🛡️ SecScan-CLI

**轻量级终端多维度安全扫描引擎**

[![MIT License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.7+](https://img.shields.io/badge/Python-3.7%2B-green.svg)](https://python.org)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero_Core-brightgreen.svg)]()
[![Cross-Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)]()

**[English](#english) · [简体中文](#简体中文) · [繁體中文](#繁體中文)**

</div>

---

## 🎉 项目介绍

**SecScan-CLI** 是一款轻量级、零核心依赖的终端安全扫描引擎。它为你的项目提供全方位的多维度安全分析 —— 从依赖漏洞和凭证泄露，到配置审计和许可证合规检查。

### 💡 为什么选择 SecScan-CLI？

- **零核心依赖** —— 纯 Python 实现，无需安装任何第三方包即可运行
- **四合一扫描** —— 依赖漏洞、凭证泄露、配置安全、许可证合规，一个工具搞定
- **多格式输出** —— 支持 Text、JSON、Markdown、SARIF（兼容 GitHub Code Scanning）
- **安全评分** —— 即时生成 0-100 分的安全评分
- **跨平台** —— 支持 Windows、macOS 和 Linux
- **CI/CD 就绪** —— SARIF 输出可直接集成 GitHub Code Scanning

### 🔥 差异化亮点

不同于 Trivy、Snyk 等重量级工具，SecScan-CLI 专为**即时、零配置安全检查**而设计。无需 Docker、无需数据库、无需云账号 —— 运行即出结果。

---

## ✨ 核心特性

| 特性 | 描述 |
|------|------|
| 🔍 **依赖漏洞扫描** | 扫描 `package.json`、`requirements.txt`、`Pipfile`、`pyproject.toml`、`Gemfile`、`Cargo.toml`、`go.mod`、`pom.xml` 中的已知 CVE 漏洞 |
| 🔑 **凭证泄露检测** | 检测硬编码的 API Key、密码、Token、私钥、AWS 凭证、GitHub Token、数据库连接串等 |
| ⚙️ **配置安全审计** | 审计配置文件中的调试模式、CORS 配置、SSL 禁用、默认凭证、不安全会话、JWT 配置等问题 |
| 📄 **许可证合规检查** | 检查依赖的许可证风险等级（MIT/Apache/BSD = 低风险，GPL/AGPL = 高风险） |
| 📊 **安全评分** | 根据发现的问题严重程度计算 0-100 分的安全评分 |
| 📋 **多格式报告** | 支持 Text、JSON、Markdown、SARIF 输出格式 |
| 🎯 **严重程度过滤** | 可按 critical、high、medium、low 过滤结果 |
| 🚀 **CI/CD 集成** | 发现严重问题时返回非零退出码，SARIF 格式支持 GitHub Actions |

---

## 🚀 快速开始

### 环境要求

- **Python 3.7+**（无需其他依赖）

### 安装

```bash
# 克隆仓库
git clone https://github.com/gitstq/SecScan-CLI.git
cd SecScan-CLI

# 直接运行 —— 无需安装！
python secscan.py scan /path/to/your/project
```

### 基本用法

```bash
# 扫描所有维度
python secscan.py scan ./my-project

# 扫描指定类型
python secscan.py scan ./my-project --type deps --type secret

# 输出为 JSON 格式
python secscan.py scan ./my-project --format json --output report.json

# 按严重程度过滤
python secscan.py scan ./my-project --severity high --severity critical

# 完整安全审计（含评分）
python secscan.py audit ./my-project

# 查看所有支持的扫描器
python secscan.py list
```

---

## 📖 详细使用指南

### 扫描命令

```bash
# 全量扫描（4个维度）
python secscan.py scan <目标目录> [选项]

# 安全审计（含评分）
python secscan.py audit <目标目录> [选项]

# 列出扫描器和规则
python secscan.py list [--type deps|secret|config|license]
```

### 输出格式

| 格式 | 标志 | 适用场景 |
|------|------|----------|
| **Text** | `--format text`（默认） | 终端显示，快速查看 |
| **JSON** | `--format json` | CI/CD 流水线，程序化处理 |
| **Markdown** | `--format markdown` | 文档记录，Issue 追踪 |
| **SARIF** | `--format sarif` | GitHub Code Scanning 集成 |

### 选项说明

| 选项 | 描述 |
|------|------|
| `-t, --type` | 扫描类型：`deps`、`secret`、`config`、`license`、`all` |
| `-f, --format` | 输出格式：`text`、`json`、`markdown`、`sarif` |
| `-o, --output` | 将报告写入文件 |
| `-s, --severity` | 按严重程度过滤：`low`、`medium`、`high`、`critical` |
| `-i, --ignore` | 忽略模式（glob 匹配） |
| `--no-color` | 禁用彩色输出 |
| `-v, --verbose` | 详细输出 |
| `-q, --quiet` | 静默模式 |

### CI/CD 集成（GitHub Actions）

```yaml
name: Security Scan
on: [push, pull_request]
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run SecScan-CLI
        run: |
          python secscan.py scan . --format sarif --output results.sarif --quiet
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

---

## 💡 设计思路与迭代规划

### 设计理念

1. **零依赖核心** —— 纯 Python 实现，不依赖任何外部包
2. **即时结果** —— 秒级完成扫描，而非分钟级
3. **可操作输出** —— 每个发现都包含描述和修复建议
4. **隐私优先** —— 所有扫描在本地完成，不发送任何外部数据

### 迭代规划

- [ ] **v1.1** —— 增量扫描模式、忽略文件支持（`.secscanignore`）
- [ ] **v1.2** —— 自定义规则定义、插件系统
- [ ] **v1.3** —— SBOM 生成、依赖关系图可视化
- [ ] **v2.0** —— 实时文件监控模式、IDE 插件支持

---

## 🤝 贡献指南

欢迎贡献！请查看 [CONTRIBUTING.md](CONTRIBUTING.md) 了解贡献规范。

1. Fork 本仓库
2. 创建功能分支（`git checkout -b feat/your-feature`）
3. 使用 Angular 提交规范提交
4. 发起 Pull Request

---

## 📄 开源协议

本项目基于 **MIT 协议** 开源 —— 详见 [LICENSE](LICENSE) 文件。

---

<div align="center">

**由 SecScan-CLI 贡献者用 🛡️ 打造**

</div>

---

<a id="繁體中文"></a>

# 🛡️ SecScan-CLI

**輕量級終端多維度安全掃描引擎**

[![MIT License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.7+](https://img.shields.io/badge/Python-3.7%2B-green.svg)](https://python.org)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero_Core-brightgreen.svg)]()
[![Cross-Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)]()

**[English](#english) · [简体中文](#简体中文) · [繁體中文](#繁體中文)**

</div>

---

## 🎉 專案介紹

**SecScan-CLI** 是一款輕量級、零核心依賴的終端安全掃描引擎。它為你的專案提供全方位的多維度安全分析 —— 從依賴漏洞和憑證洩露，到配置審計和許可證合規檢查。

### 💡 為什麼選擇 SecScan-CLI？

- **零核心依賴** —— 純 Python 實現，無需安裝任何第三方套件即可運行
- **四合一掃描** —— 依賴漏洞、憑證洩露、配置安全、許可證合規，一個工具搞定
- **多格式輸出** —— 支援 Text、JSON、Markdown、SARIF（相容 GitHub Code Scanning）
- **安全評分** —— 即時生成 0-100 分的安全評分
- **跨平台** —— 支援 Windows、macOS 和 Linux
- **CI/CD 就緒** —— SARIF 輸出可直接整合 GitHub Code Scanning

### 🔥 差異化亮點

不同於 Trivy、Snyk 等重量級工具，SecScan-CLI 專為**即時、零配置安全檢查**而設計。無需 Docker、無需資料庫、無需雲端帳號 —— 運行即出結果。

---

## ✨ 核心特性

| 特性 | 描述 |
|------|------|
| 🔍 **依賴漏洞掃描** | 掃描 `package.json`、`requirements.txt`、`Pipfile`、`pyproject.toml`、`Gemfile`、`Cargo.toml`、`go.mod`、`pom.xml` 中的已知 CVE 漏洞 |
| 🔑 **憑證洩露檢測** | 檢測硬編碼的 API Key、密碼、Token、私鑰、AWS 憑證、GitHub Token、資料庫連線字串等 |
| ⚙️ **配置安全審計** | 審計配置檔案中的除錯模式、CORS 配置、SSL 禁用、預設憑證、不安全會話、JWT 配置等問題 |
| 📄 **許可證合規檢查** | 檢查依賴的許可證風險等級（MIT/Apache/BSD = 低風險，GPL/AGPL = 高風險） |
| 📊 **安全評分** | 根據發現的問題嚴重程度計算 0-100 分的安全評分 |
| 📋 **多格式報告** | 支援 Text、JSON、Markdown、SARIF 輸出格式 |
| 🎯 **嚴重程度過濾** | 可按 critical、high、medium、low 過濾結果 |
| 🚀 **CI/CD 整合** | 發現嚴重問題時返回非零退出碼，SARIF 格式支援 GitHub Actions |

---

## 🚀 快速開始

### 環境要求

- **Python 3.7+**（無需其他依賴）

### 安裝

```bash
# 克隆倉庫
git clone https://github.com/gitstq/SecScan-CLI.git
cd SecScan-CLI

# 直接運行 —— 無需安裝！
python secscan.py scan /path/to/your/project
```

### 基本用法

```bash
# 掃描所有維度
python secscan.py scan ./my-project

# 掃描指定類型
python secscan.py scan ./my-project --type deps --type secret

# 輸出為 JSON 格式
python secscan.py scan ./my-project --format json --output report.json

# 按嚴重程度過濾
python secscan.py scan ./my-project --severity high --severity critical

# 完整安全審計（含評分）
python secscan.py audit ./my-project

# 查看所有支援的掃描器
python secscan.py list
```

---

## 📖 詳細使用指南

### 掃描命令

```bash
# 全量掃描（4個維度）
python secscan.py scan <目標目錄> [選項]

# 安全審計（含評分）
python secscan.py audit <目標目錄> [選項]

# 列出掃描器和規則
python secscan.py list [--type deps|secret|config|license]
```

### 輸出格式

| 格式 | 標誌 | 適用場景 |
|------|------|----------|
| **Text** | `--format text`（預設） | 終端顯示，快速查看 |
| **JSON** | `--format json` | CI/CD 管線，程式化處理 |
| **Markdown** | `--format markdown` | 文件記錄，Issue 追蹤 |
| **SARIF** | `--format sarif` | GitHub Code Scanning 整合 |

### 選項說明

| 選項 | 描述 |
|------|------|
| `-t, --type` | 掃描類型：`deps`、`secret`、`config`、`license`、`all` |
| `-f, --format` | 輸出格式：`text`、`json`、`markdown`、`sarif` |
| `-o, --output` | 將報告寫入檔案 |
| `-s, --severity` | 按嚴重程度過濾：`low`、`medium`、`high`、`critical` |
| `-i, --ignore` | 忽略模式（glob 匹配） |
| `--no-color` | 停用彩色輸出 |
| `-v, --verbose` | 詳細輸出 |
| `-q, --quiet` | 靜默模式 |

### CI/CD 整合（GitHub Actions）

```yaml
name: Security Scan
on: [push, pull_request]
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run SecScan-CLI
        run: |
          python secscan.py scan . --format sarif --output results.sarif --quiet
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

---

## 💡 設計思路與迭代規劃

### 設計理念

1. **零依賴核心** —— 純 Python 實現，不依賴任何外部套件
2. **即時結果** —— 秒級完成掃描，而非分鐘級
3. **可操作輸出** —— 每個發現都包含描述和修復建議
4. **隱私優先** —— 所有掃描在本地完成，不發送任何外部資料

### 迭代規劃

- [ ] **v1.1** —— 增量掃描模式、忽略檔案支援（`.secscanignore`）
- [ ] **v1.2** —— 自訂規則定義、外掛系統
- [ ] **v1.3** —— SBOM 生成、依賴關係圖視覺化
- [ ] **v2.0** —— 即時檔案監控模式、IDE 外掛支援

---

## 🤝 貢獻指南

歡迎貢獻！請查看 [CONTRIBUTING.md](CONTRIBUTING.md) 了解貢獻規範。

1. Fork 本倉庫
2. 建立功能分支（`git checkout -b feat/your-feature`）
3. 使用 Angular 提交規範提交
4. 發起 Pull Request

---

## 📄 開源協議

本專案基於 **MIT 協議** 開源 —— 詳見 [LICENSE](LICENSE) 檔案。

---

<div align="center">

**由 SecScan-CLI 貢獻者用 🛡️ 打造**

</div>
