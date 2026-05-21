# 🛡️ CodeGuard AI

**Multi-Agent AI-Powered Code Security Audit Platform**

CodeGuard AI is an autonomous security auditing system that uses a multi-agent architecture powered by LLMs to perform deep code security analysis, vulnerability detection, automated fix generation, and comprehensive reporting. Built for teams that need continuous, intelligent security oversight across large codebases.

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    CodeGuard AI Orchestrator                  │
├──────────┬──────────┬──────────┬──────────┬─────────────────┤
│ Planner  │ Scanner  │ Analyzer │ Fixer    │ Reporter        │
│ Agent    │ Agents   │ Agent    │ Agent    │ Agent           │
├──────────┼──────────┼──────────┼──────────┼─────────────────┤
│ Task     │ • SAST   │ Vuln     │ Auto     │ • Executive     │
│ Decomp   │ • Deps   │ Classify │ Patch    │   Summary       │
│ Priority │ • Secret │ Impact   │ Generate │ • Technical     │
│ Assign   │ • Pattern│ Context  │ Validate │ • Compliance    │
│          │ • Config │ Chain    │ PR Draft │ • Trend         │
└──────────┴──────────┴──────────┴──────────┴─────────────────┘
                            │
                    ┌───────┴───────┐
                    │  MiMo V2.5    │
                    │  API Engine   │
                    └───────────────┘
```

## ✨ Key Features

- **5 Specialized AI Agents** working in orchestrated pipelines
- **Deep Reasoning Chains** for vulnerability analysis (multi-turn, context-aware)
- **Automated Fix Generation** with validation and PR-ready patches
- **Multi-Repository Scanning** — audit entire orgs in one run
- **Compliance Mapping** (OWASP, CWE, SOC2, GDPR)
- **Trend Analysis** — track security posture over time
- **Token-Intensive by Design** — deep analysis = heavy API usage (~2-5M tokens/audit)

## 🚀 Quick Start

### Prerequisites
- Python 3.10+
- Xiaomi MiMo API Key (from [platform.xiaomimimo.com](https://platform.xiaomimimo.com))

### Installation

```bash
git clone https://github.com/yourusername/codeguard-ai.git
cd codeguard-ai
pip install -r requirements.txt
cp config/config.example.yaml config/config.yaml
# Edit config.yaml with your MiMo API key
```

### Run a Full Audit

```bash
# Audit a single repository
python -m codeguard audit /path/to/repo --deep

# Audit multiple repositories
python -m codeguard audit /repos/* --parallel --workers 4

# Continuous monitoring mode
python -m codeguard monitor /path/to/repo --interval 1h

# Generate compliance report
python -m codeguard report --format html --compliance owasp-top10
```

## 📊 Token Consumption Profile

This tool is designed for deep analysis. A typical audit consumes:

| Scan Type | Tokens/Run | Frequency | Monthly Estimate |
|-----------|-----------|-----------|-----------------|
| Quick Scan | ~200K | Per commit | ~6M |
| Deep Audit | ~2M | Weekly | ~8M |
| Full Pipeline | ~5M | Monthly | ~5M |
| Multi-Repo (10) | ~15M | Weekly | ~60M |
| Continuous Monitor | ~500K/h | 24/7 | ~360M |
| **Total (team of 5)** | | | **~440M/month** |

## 🤖 Agent Pipeline Details

### 1. Planner Agent
Decomposes audit tasks, prioritizes based on risk, assigns work to specialized scanner agents. Uses chain-of-thought reasoning for optimal task distribution.

### 2. Scanner Agents (4 specialized)
- **SAST Agent**: Static analysis — finds injection, XSS, buffer overflows, race conditions
- **Dependency Agent**: CVE scanning, version analysis, transitive dependency risks
- **Secret Agent**: Hardcoded credentials, API keys, tokens, connection strings
- **Pattern Agent**: Anti-patterns, unsafe configurations, architectural weaknesses

### 3. Analyzer Agent
Takes raw findings, deduplicates, classifies severity using multi-turn reasoning, maps to compliance frameworks, assesses real-world exploitability vs theoretical risk.

### 4. Fixer Agent
Generates context-aware patches for each vulnerability. Validates fixes don't break existing functionality. Produces PR-ready diffs with detailed explanations.

### 5. Reporter Agent
Synthesizes all findings into structured reports — executive summaries for leadership, technical deep-dives for engineers, compliance matrices for auditors.

## 📁 Project Structure

```
codeguard-ai/
├── agents/              # Core agent framework
│   ├── base.py          # Base agent class with MiMo API integration
│   ├── orchestrator.py  # Multi-agent orchestrator
│   ├── planner.py       # Task decomposition agent
│   ├── analyzer.py      # Vulnerability analysis agent
│   ├── fixer.py         # Auto-fix generation agent
│   └── reporter.py      # Report synthesis agent
├── scanners/            # Scanner implementations
│   ├── sast.py          # Static analysis scanner
│   ├── dependency.py    # Dependency/CVE scanner
│   ├── secret.py        # Secret detection scanner
│   └── pattern.py       # Anti-pattern scanner
├── reporters/           # Output formatters
│   ├── html.py          # HTML report generator
│   ├── json.py          # JSON/SARIF output
│   └── slack.py         # Slack/Teams notifications
├── config/              # Configuration
│   ├── config.example.yaml
│   └── rules/           # Custom rule definitions
├── templates/           # Report templates
├── tests/               # Test suite
├── docs/                # Documentation
├── examples/            # Example configs and outputs
├── main.py              # CLI entrypoint
├── requirements.txt
└── README.md
```

## 🔧 Configuration

```yaml
# config/config.yaml
api:
  provider: xiaomi_mimo
  base_url: https://api.xiaomimimo.com/v1
  api_key: ${MIMO_API_KEY}
  model: MiMo-V2.5-Pro
  max_tokens: 8192
  temperature: 0.1  # Low temp for security analysis

agents:
  orchestrator:
    max_parallel: 4
    timeout: 600
  planner:
    reasoning_depth: deep  # deep = more tokens, better analysis
  analyzer:
    multi_turn: true
    max_iterations: 5
  fixer:
    validate_fixes: true
    generate_tests: true

scanning:
  severity_threshold: low  # low, medium, high, critical
  max_file_size: 1MB
  exclude_patterns:
    - "node_modules/**"
    - ".git/**"
    - "vendor/**"
  compliance:
    - owasp-top10
    - cwe-top25

reporting:
  format: html
  include_fix_suggestions: true
  include_executive_summary: true
  trend_analysis: true
```

## 📈 Why This Needs High Token Budget

1. **Multi-turn reasoning**: Each vulnerability requires 3-5 API calls for deep analysis
2. **Context windows**: Full file + surrounding context for accurate detection
3. **Fix generation**: Requires understanding entire codebase architecture
4. **Compliance mapping**: Each finding maps to multiple frameworks
5. **Continuous monitoring**: 24/7 scanning = sustained high consumption
6. **Team scale**: 5 developers × daily audits = massive throughput

## 🛠️ Tech Stack

- **Python 3.10+** — Core runtime
- **Xiaomi MiMo V2.5-Pro** — Primary LLM for reasoning
- **AST Parsing** — Python `ast`, `tree-sitter` for multi-language
- **asyncio** — Concurrent agent execution
- **Rich** — Beautiful CLI output
- **Jinja2** — Report templating

## 📄 License

MIT License — see [LICENSE](LICENSE)

## 🤝 Contributing

Contributions welcome! See [CONTRIBUTING.md](docs/CONTRIBUTING.md)

---

*Built with ❤️ and Xiaomi MiMo V2.5*
