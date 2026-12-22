#!/usr/bin/env python3
"""
AgentBudgetGuard - Zero-dependency CLI tool for LLM token and cost analysis
Parses OpenAI, Anthropic, and Gemini usage logs (JSONL) and estimates cost.
"""

import sys
import os
import json
import argparse
from pathlib import Path

PRICING_TABLE = {
    "gpt-4o": {"input": 2.50, "output": 10.00},
    "gpt-4o-mini": {"input": 0.15, "output": 0.60},
    "claude-3-5-sonnet": {"input": 3.00, "output": 15.00},
    "claude-3-5-haiku": {"input": 0.80, "output": 4.00},
    "gemini-2.5-flash": {"input": 0.075, "output": 0.30},
    "gemini-2.5-pro": {"input": 1.25, "output": 5.00},
}

def analyze_logs(log_path):
    p = Path(log_path)
    total_input_tokens = 0
    total_output_tokens = 0
    total_estimated_usd = 0.0
    model_breakdown = {}

    files = [p] if p.is_file() else list(p.rglob("*.jsonl")) + list(p.rglob("*.json"))

    for fp in files:
        try:
            for line in fp.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                    model = record.get("model", "unknown")
                    usage = record.get("usage", record)
                    in_tok = usage.get("prompt_tokens", usage.get("input_tokens", usage.get("in", 0)))
                    out_tok = usage.get("completion_tokens", usage.get("output_tokens", usage.get("out", 0)))

                    total_input_tokens += in_tok
                    total_output_tokens += out_tok

                    rates = PRICING_TABLE.get(model, {"input": 1.00, "output": 3.00})
                    cost = (in_tok * rates["input"] + out_tok * rates["output"]) / 1_000_000
                    total_estimated_usd += cost

                    if model not in model_breakdown:
                        model_breakdown[model] = {"input_tokens": 0, "output_tokens": 0, "estimated_usd": 0.0}
                    model_breakdown[model]["input_tokens"] += in_tok
                    model_breakdown[model]["output_tokens"] += out_tok
                    model_breakdown[model]["estimated_usd"] += cost
                except json.JSONDecodeError:
                    continue
        except Exception as e:
            print(f"Error reading {fp}: {e}", file=sys.stderr)

    return {
        "total_input_tokens": total_input_tokens,
        "total_output_tokens": total_output_tokens,
        "total_tokens": total_input_tokens + total_output_tokens,
        "total_estimated_usd": round(total_estimated_usd, 4),
        "model_breakdown": model_breakdown
    }

def main():
    parser = argparse.ArgumentParser(description="AgentBudgetGuard: LLM Token & Cost Analyzer")
    parser.add_argument("path", nargs="?", default=".", help="Path to log file or directory")
    parser.add_argument("--json", action="store_true", help="Output in JSON format")
    args = parser.parse_args()

    result = analyze_logs(args.path)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("AgentBudgetGuard Cost & Token Analysis Report")
        print("=" * 50)
        print(f"Total Tokens:     {result['total_tokens']:,} ({result['total_input_tokens']:,} in, {result['total_output_tokens']:,} out)")
        print(f"Estimated Cost:   ${result['total_estimated_usd']:.4f} USD")
        print("-" * 50)
        print("Model Breakdown:")
        for m, stats in result["model_breakdown"].items():
            print(f"  - {m}: {stats['input_tokens']:,} in / {stats['output_tokens']:,} out -> ${stats['estimated_usd']:.4f}")

if __name__ == "__main__":
    main()
