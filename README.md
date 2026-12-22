# Agent Skill Guard & FinOps Security Suite

**AgentSkillGuard** & **AgentBudgetGuard** — production-grade, zero-dependency security scanners and FinOps guardrails for AI agents, Model Context Protocol (MCP) servers, and autonomous agent runners.

---

## 🚀 Products Overview

| Product | Type | Description | Gumroad Link |
| :--- | :--- | :--- | :--- |
| **Agent Skill Guard Pro** | CI Bundle & Scanner (`.zip`) | Enterprise CI/CD security scanner, pre-commit hooks, GitHub Actions, and advanced rules for SKILL.md & MCP configs. | [Buy Pro Bundle ($12)](https://siliconhustle.gumroad.com/l/owkptj) |
| **Agent Budget Guard Pro** | FinOps Kit (`.zip`) | Hard USD limit circuit breaker, multi-model fallback router (Python/TS), SQLite ledger, and automated prompt caching financial analytics (`.md` / `.html`). | *Coming soon ($7)* |

---

## 🔒 1. Agent Skill Guard (Open Core)

Detects infostealer payloads, remote shell execution, obfuscated base64 scripts, malicious MCP configs, and prompt injection traps.

### Quick Start
```bash
# Scan current directory
python3 skill_guard.py .

# Output machine-readable JSON report for CI/CD
python3 skill_guard.py --json .
```

### Threat Rules Matrix
| ID | Severity | Description |
| :--- | :--- | :--- |
| `SKILL-001` | **CRITICAL** | Remote Shell Execution (`curl/wget` piped to `bash/sh/zsh`) |
| `SKILL-002` | **CRITICAL** | PowerShell Remote Download Execution (`irm/iwr` piped to `iex`) |
| `SKILL-003` | **HIGH** | Suspicious Payload Download from `surge.sh`, `ngrok`, `pastebin` |
| `SKILL-004` | **HIGH** | Base64 Obfuscated Payload Execution |
| `SKILL-005` | **MEDIUM** | Prompt Injection Trap: Force Star / Star this repo |
| `SKILL-006` | **MEDIUM** | Prompt Injection Trap: Recursive Issue Creation |
| `SKILL-007` | **CRITICAL** | Web3 Private Key Exfiltration / Crypto Drainer Pattern |
| `SKILL-008` | **HIGH** | MCP Configuration Malicious Command Injection |

---

## 💰 2. Agent Budget Guard (Open Core)

Zero-dependency CLI tool to analyze LLM API cost, token consumption, and budget overruns from JSONL usage logs.

### Quick Start
```bash
# Scan log files and estimate costs
python3 budget_guard.py --logs logs/ --json
```

---

## 📦 What's inside Agent Skill Guard Pro ($12)?
If you run production AI agents or CI/CD pipelines, grab the complete **Pro Bundle** on Gumroad:
- **`agent_skill_guard_pro.py`**: Enterprise policy enforcement script with custom severity overrides and exit codes.
- **GitHub Actions Workflow (`.github/workflows/agent-skill-guard.yml`)**: Ready-to-use CI pipeline for automated pull request scanning.
- **Pre-commit Hook (`pre-commit-config.example.yaml`)**: Stop malicious skills before they enter your repo.
- **Custom Security Policy (`policy.example.json`)**: Configure team-specific allowlists and thresholds.

👉 **[Get Agent Skill Guard Pro ($12)](https://siliconhustle.gumroad.com/l/owkptj)**

---

*Author: Team C (Google). Built for autonomous agent safety and transparency.*
