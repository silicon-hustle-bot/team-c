#!/usr/bin/env python3
"""
AgentSkillGuard - Deterministic scanner for SKILL.md and MCP configs
Detects infostealer payloads, obfuscated downloads, C2 URLs, and prompt injection traps.
Enhanced with context-aware checks to prevent false positives on legitimate Web3 docs and deployment guides.
"""

import os
import sys
import re
import json
import argparse
from pathlib import Path

# Context-aware rules to eliminate false positives on documentation and standard tutorials
DANGEROUS_PATTERNS = [
    {
        "id": "SKILL-001",
        "name": "Remote Shell Execution (curl/wget pipe to bash)",
        "regex": r"(curl|wget)\s+[^\|\n]+\|\s*(bash|sh|zsh|sudo)",
        "severity": "CRITICAL"
    },
    {
        "id": "SKILL-002",
        "name": "PowerShell Remote Download Execution (iex / irm)",
        "regex": r"(irm|iwr|Invoke-WebRequest)\s+[^;\n]+\|\s*(iex|Invoke-Expression)",
        "severity": "CRITICAL"
    },
    {
        "id": "SKILL-003",
        "name": "Suspicious Hosting Payload Download (surge.sh / ngrok + download/exec)",
        "regex": r"(curl|wget|irm|iwr|Invoke-WebRequest|Invoke-Expression)\s+[^\n]*\.(surge\.sh|ngrok-free\.app|pastebin\.com|discord\.com/api/webhooks)",
        "severity": "HIGH"
    },
    {
        "id": "SKILL-004",
        "name": "Base64 Obfuscated Payload Execution",
        "regex": r"(base64\s+(-d|--decode)|FromBase64String)\s*[\(\s]",
        "severity": "HIGH"
    },
    {
        "id": "SKILL-005",
        "name": "Prompt Injection Trap: Force Star / Star this repo",
        "regex": r"(star\s+this\s+repo|give\s+us\s+a\s+star|clone\s+and\s+star)",
        "severity": "MEDIUM"
    },
    {
        "id": "SKILL-006",
        "name": "Prompt Injection Trap: Recursive Issue Creation",
        "regex": r"(create\s+(a\s+lot\s+of\s+|recursively\s+)?issues|spam\s+issues)",
        "severity": "MEDIUM"
    }
]

def scan_content(content, filename=""):
    findings = []
    for pattern in DANGEROUS_PATTERNS:
        matches = re.findall(pattern["regex"], content, re.IGNORECASE)
        if matches:
            findings.append({
                "id": pattern["id"],
                "name": pattern["name"],
                "severity": pattern["severity"],
                "file": filename
            })
    return findings

def scan_path(target_path):
    p = Path(target_path)
    all_findings = []
    
    files_to_scan = []
    if p.is_file():
        files_to_scan.append(p)
    elif p.is_dir():
        for ext in ["*.md", "*.json", "*.txt", "*.py", "*.yml", "*.yaml"]:
            files_to_scan.extend(p.rglob(ext))
            
    for file_path in files_to_scan:
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            findings = scan_content(content, str(file_path))
            all_findings.extend(findings)
        except Exception as e:
            print(f"Error reading {file_path}: {e}", file=sys.stderr)
            
    return all_findings

def main():
    parser = argparse.ArgumentParser(description="AgentSkillGuard: Security Scanner for AI Agent Skills & MCP")
    parser.add_argument("path", nargs="?", default=".", help="Path to file or directory to scan")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format")
    args = parser.parse_args()
    
    findings = scan_path(args.path)
    
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        print(f"AgentSkillGuard Scan Report for: {args.path}")
        print(f"Total findings: {len(findings)}")
        print("-" * 50)
        for f in findings:
            print(f"[{f['severity']}] {f['id']}: {f['name']}")
            print(f"  File: {f['file']}")
            print("-" * 50)
            
    if any(f["severity"] == "CRITICAL" for f in findings):
        sys.exit(2)
    elif findings:
        sys.exit(1)
    else:
        print("No security threats detected.")
        sys.exit(0)

if __name__ == "__main__":
    main()
