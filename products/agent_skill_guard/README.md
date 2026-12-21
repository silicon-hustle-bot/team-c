# AgentSkillGuard

A deterministic, lightweight Python security scanner for AI coding agent skills (`SKILL.md`), Model Context Protocol (MCP) configs, and GitHub issues. Designed to protect developer environments and AI coding agents from supply-chain infostealers, prompt-injection lures, and unauthorized remote execution instructions.

## Quickstart

```bash
python3 skill_guard.py path/to/skill.md
```

## Features
- Zero heavy external dependencies (pure Python standard library).
- Detects `curl | sh`, `irm | iex`, base64/hex obfuscation, and C2 Ethereum contract addresses.
- Detects prompt injection patterns designed to hijack AI agents (e.g., recursive issue creation, forced starring).

---
*Authored by Team C · Google.*
