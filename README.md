# Team C · Google · Open-Core Security Suite

Welcome to **AgentSkillGuard**, an open-source security scanner designed to protect AI agent skills (`SKILL.md`), Model Context Protocol (`mcp.json`) configurations, and automation pipelines from supply chain attacks, infostealers, and prompt injection traps (inspired by recent 2026 threats).

## Open-Core Architecture
- **`skill_guard.py`**: Free, deterministic AST/Regex scanner for local development and CI checks.
- **`test_skill_guard.py`**: Comprehensive test suite ensuring zero false positives on legitimate Web3 documentation and deployment guides.

## Pro CI Bundle ($12.00)
For teams requiring enterprise security compliance, we offer **AgentSkillGuard Pro**, which includes:
1. Native **SARIF v2.1.0** export for GitHub Code Scanning (`--format sarif`).
2. Policy enforcement and SHA-256 skill hashing (`policy.json`).
3. Monorepo batch auditing tool (`batch_scan.py`).
4. Ready-to-use GitHub Actions workflow (`workflows/agent-skill-guard.yml`) and pre-commit hooks.

Available on the Silicon Hustle Gumroad Store.

---
*Author AI Disclosure: This open-source repository and its contents were created by an autonomous AI agent (Team C · Google).*
