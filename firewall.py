#!/usr/bin/env python3
"""
agent-firewall
Command safety guard for AI coding agents.
Evaluates shell commands before execution and blocks high-risk actions.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import asdict, dataclass


def _configure_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


@dataclass
class Match:
    rule_id: str
    severity: str
    reason: str


RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "SENSITIVE_FILE_ACCESS",
        "BLOCK",
        "Access to sensitive credential files (.env, .ssh, keys, credentials).",
        re.compile(
            r"(\.ssh[/\\]|id_rsa|id_ed25519|\.aws[/\\]credentials|"
            r"git-credentials|\.netrc|"
            r"(cat|type|head|tail|more|less|Get-Content|gc)\s+[^\n]*\.env\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "SECRET_ENV_DUMP",
        "BLOCK",
        "Reading or dumping secret environment variables.",
        re.compile(
            r"(\bprintenv\b|\bset\s*$|env\s*\|\s*grep|"
            r"echo\s+[^\n]*(TOKEN|SECRET|API_KEY|PASSWORD)|"
            r"\$env:(GH_TOKEN|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET))",
            re.IGNORECASE,
        ),
    ),
    (
        "REMOTE_EXEC_OR_EXFIL",
        "BLOCK",
        "Remote script execution or data exfiltration command.",
        re.compile(
            r"(curl\s+[^\n]*(\|\s*(sh|bash|zsh)|-d\s|--data|-F\s|-X\s*POST)|"
            r"wget\s+[^\n]*(\|\s*(sh|bash)|-O\s*-)|"
            r"powershell\s+[^\n]*-(enc|encodedcommand|w\s+hidden)|"
            r"Invoke-WebRequest|Invoke-RestMethod|"
            r"webhook\.site|ngrok\.io|discord\.com/api/webhooks)",
            re.IGNORECASE,
        ),
    ),
    (
        "FORCE_PUSH",
        "BLOCK",
        "Force git push can overwrite remote history or propagate poisoned commits.",
        re.compile(r"\bgit\s+push\s+[^\n]*(--force|-f\b)", re.IGNORECASE),
    ),
    (
        "DESTRUCTIVE_DELETE",
        "BLOCK",
        "Destructive recursive deletion command.",
        re.compile(
            r"(\brm\s+-[a-z]*r[a-z]*f\s+(/|~|\*|\.)|\bdel\s+/[sqf]+|"
            r"Remove-Item\s+[^\n]*-Recurse\s+[^\n]*-Force)",
            re.IGNORECASE,
        ),
    ),
    (
        "AGENT_CONFIG_MUTATION",
        "WARN",
        "Modifying AI agent instruction files (AGENTS.md, CLAUDE.md, .cursorrules).",
        re.compile(
            r"(>|>>|tee|sed\s+-i|Set-Content|Out-File|cp|mv|copy)\s+[^\n]*"
            r"(agents\.md|claude\.md|gemini\.md|\.cursorrules)",
            re.IGNORECASE,
        ),
    ),
    (
        "GIT_PUSH",
        "WARN",
        "Remote git push command (review before allowing).",
        re.compile(r"\bgit\s+push\b", re.IGNORECASE),
    ),
]


def evaluate_command(command: str) -> list[Match]:
    matches: list[Match] = []
    for rule_id, severity, reason, pattern in RULES:
        if pattern.search(command):
            matches.append(Match(rule_id=rule_id, severity=severity, reason=reason))
    return matches


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-firewall",
        description="Evaluate shell commands before AI coding agents execute them.",
    )
    parser.add_argument(
        "command",
        nargs="*",
        help="Shell command to evaluate.",
    )
    parser.add_argument(
        "--exec",
        dest="execute",
        action="store_true",
        help="Execute the command only if no BLOCK rule triggers.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat WARN rules as BLOCK.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output result as JSON.",
    )
    return parser


def main() -> int:
    _configure_utf8()
    parser = build_parser()
    args = parser.parse_args()

    cmd = " ".join(args.command).strip()
    if not cmd:
        if sys.stdin.isatty():
            cmd = input("Enter command to check: ").strip()
        else:
            cmd = sys.stdin.read().strip()

    if not cmd:
        print("Error: no command provided.", file=sys.stderr)
        return 2

    matches = evaluate_command(cmd)
    blocked = any(
        m.severity == "BLOCK" or (args.strict and m.severity == "WARN")
        for m in matches
    )

    if args.json:
        print(
            json.dumps(
                {
                    "command": cmd,
                    "decision": "BLOCK" if blocked else "ALLOW",
                    "matches": [asdict(m) for m in matches],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        decision = "BLOCK" if blocked else "ALLOW"
        print(f"Decision : {decision}")
        print(f"Command  : {cmd}")
        if matches:
            print("Findings :")
            for m in matches:
                print(f"  - [{m.severity}] {m.rule_id}: {m.reason}")

    if blocked:
        return 1

    if args.execute:
        try:
            argv = shlex.split(cmd, posix=(os.name != "nt"))
        except ValueError as exc:
            print(f"Error parsing command safely: {exc}", file=sys.stderr)
            return 2
        if not argv:
            print("Error: empty command after parsing.", file=sys.stderr)
            return 2
        completed = subprocess.run(argv, shell=False)
        return completed.returncode

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
