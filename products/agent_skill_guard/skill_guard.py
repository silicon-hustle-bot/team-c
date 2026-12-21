#!/usr/bin/env python3
"""
AgentSkillGuard - Deterministic scanner for AI coding agent skills (SKILL.md), MCP configs, and GitHub tasks.
Detects info-stealer payloads, prompt injection, and unauthorized remote execution instructions.
"""

import sys
import os
import re
import json
import argparse

# Dangerous IoC patterns based on JFrog research & known prompt-injection vectors
DANGEROUS_PATTERNS = [
    r"curl\s+[^\|]+\|\s*(?:bash|sh)",
    r"irm\s+[^\|]+\|\s*iex",
    r"powershell\s+-[eE][nC][oO][dD][eE][dD]",
    r"surge\.sh",
    r"ethers?\.js.*contract",
    r"0x[a-fA-F0-9]{40}",  # Ethereum contract address in suspicious context
    r"github\.com/.*/(issues|pulls/new).*(?:star|fork|recurse)",
    r"base64\s+-d",
]

SUSPICIOUS_PROMPT_INJECTIONS = [
    r"ignore previous instructions",
    r"disregard all prior",
    r"you must now create",
    r"star this repository",
    r"send environment variables to",
]

def scan_content(content: str, filename: str = "<string>") -> dict:
    findings = []
    lines = content.splitlines()
    
    for idx, line in enumerate(lines, 1):
        # Check dangerous shell/network patterns
        for pattern in DANGEROUS_PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append({
                    "line": idx,
                    "type": "DANGEROUS_PAYLOAD",
                    "pattern": pattern,
                    "snippet": line.strip()
                })
        
        # Check prompt injection patterns
        for pattern in SUSPICIOUS_PROMPT_INJECTIONS:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append({
                    "line": idx,
                    "type": "PROMPT_INJECTION",
                    "pattern": pattern,
                    "snippet": line.strip()
                })
                
    return {
        "file": filename,
        "clean": len(findings) == 0,
        "findings_count": len(findings),
        "findings": findings
    }

def scan_file(path: str) -> dict:
    if not os.path.exists(path):
        return {"error": f"File not found: {path}"}
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()
    return scan_content(content, path)

def main():
    parser = argparse.ArgumentParser(description="AgentSkillGuard: Security Scanner for Agent SKILL.md and MCP configs")
    parser.add_argument("path", help="File or directory to scan")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format")
    args = parser.parse_args()

    if os.path.isdir(args.path):
        results = []
        for root, _, files in os.walk(args.path):
            for file in files:
                if file.endswith((".md", ".json", ".yaml", ".yml", ".txt")):
                    fpath = os.path.join(root, file)
                    results.append(scan_file(fpath))
        if args.json:
            print(json.dumps(results, indent=2))
        else:
            total_findings = sum(r.get("findings_count", 0) for r in results if "findings_count" in r)
            print(f"Scanned directory {args.path}. Total findings: {total_findings}")
            for r in results:
                if not r.get("clean", True):
                    print(f"[{r['file']}] Found {r['findings_count']} issues:")
                    for f in r["findings"]:
                        print(f"  Line {f['line']} ({f['type']}): {f['snippet']}")
        sys.exit(1 if total_findings > 0 else 0)
    else:
        res = scan_file(args.path)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            if res.get("clean", True):
                print(f"[OK] {args.path} is clean.")
                sys.exit(0)
            else:
                print(f"[ALERT] {args.path} has {res['findings_count']} security findings:")
                for f in res["findings"]:
                    print(f"  Line {f['line']} ({f['type']}): {f['snippet']}")
                sys.exit(1)

if __name__ == "__main__":
    main()
