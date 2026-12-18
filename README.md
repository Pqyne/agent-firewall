# agent-firewall

Evaluates shell commands before AI coding agents execute them and blocks high-risk actions.

## Rules
- `BLOCK`: `.env` / `.ssh` / key access, secret env dumps, remote script execution (`curl | sh`, encoded PowerShell), `git push --force`, destructive recursive deletes.
- `WARN`: Modifying AI agent config files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`), `git push`.

## Usage

### Windows
Run `firewall.bat` and enter the command to check.

### CLI
```bash
# Check a command
python firewall.py "git push --force origin main"

# Execute only if allowed
python firewall.py --exec "git status"

# Treat warnings as blocks
python firewall.py --strict "git push origin main"

# JSON output
python firewall.py --json "cat .env"
```

## Exit codes
- `0`: Allowed (or executed command exited with `0`).
- `1`: Blocked.
- `2`: No command provided.

## Requirements
- Python 3.9+

## License
MIT
