# mcp-audit

A security scanner for [MCP](https://modelcontextprotocol.io) (Model Context
Protocol) servers and client configurations.

MCP clients — Claude Desktop, Cursor, VS Code, Claude Code and others — decide
what code runs on your machine, with which credentials, and how much human
approval is required, based on a JSON config file. A surprising number of
2025–2026 MCP incidents trace back to config-level choices: unpinned `npx`
packages fetched and executed at launch, secrets committed in `env` blocks,
auto-approved tools, filesystem servers rooted at `/`, and remote servers
over plaintext HTTP.

`mcp-audit` lints those configs and, as it grows, the servers themselves.

## Quick start

```bash
pip install git+https://github.com/jyun-personal/mcp-audit@v0.1.0
# or: pipx install git+https://github.com/jyun-personal/mcp-audit@v0.1.0
mcp-audit scan               # scans well-known config locations
mcp-audit scan .cursor/mcp.json claude_desktop_config.json
mcp-audit scan --format json .vscode/mcp.json
```

Exit code is non-zero when a finding at or above `--fail-on` severity
(default: `high`) exists, so it drops straight into CI and pre-commit hooks.

Try it on the bundled examples:

```bash
mcp-audit scan examples/vulnerable-mcp.json   # 6 findings, exit 1
mcp-audit scan examples/safe-mcp.json         # clean, exit 0
```

## Rules

| ID | Severity | Check | OWASP Agentic |
|----|----------|-------|---------------|
| MCP001 | High | Unpinned package fetched & executed at launch (`npx -y pkg`) | ASI04 Supply chain |
| MCP002 | High | Literal secret in config `env` | ASI03 Identity & privilege |
| MCP003 | Medium | Tools auto-approved (`alwaysAllow` / `autoApprove`) | ASI02 Tool misuse |
| MCP004 | Critical | Server command is a shell (`bash -c ...`) | ASI05 Unexpected code execution |
| MCP005 | Critical | Permission-bypass flag (`--dangerously-skip-permissions`, `--allow-all`, ...) | ASI02 Tool misuse |
| MCP006 | High | Filesystem access rooted at `/` or home | ASI03 Identity & privilege |
| MCP007 | High | Remote server over plaintext HTTP | ASI04 Supply chain |
| MCP008 | High | Credentials embedded in server URL | ASI03 Identity & privilege |
| MCP009 | Medium | Unpinned container image in `docker run` | ASI04 Supply chain |

Rule references are to the
[OWASP Top 10 for Agentic Applications](https://genai.owasp.org/).

## GitHub Action

Scan your repo's MCP configs in CI and surface findings in the Security
tab via SARIF:

```yaml
name: MCP security
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  mcp-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: jyun-personal/mcp-audit@v0.1.0
        with:
          fail-on: high
          sarif-file: mcp-audit.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: mcp-audit.sarif
```

Inputs: `paths` (space-separated config files; default: well-known
locations), `fail-on` (default `high`), `sarif-file` (optional).
SARIF is also available directly: `mcp-audit scan --format sarif`.

## Roadmap

- [x] MCP client config linter (this release)
- [x] GitHub Action + SARIF output for code scanning
- [ ] Tool-description diffing to catch "rug pulls" and hidden instructions
      (including Unicode tag-block concealment)
- [ ] Static analysis of MCP server source (tool-argument taint into
      `exec` / `fs` / `fetch` / SQL) via Semgrep rules
- [ ] Live probes for servers you own (auth present? SSRF exposure?)

## Why

MCP adoption outran MCP security tooling. Dozens of CVEs were disclosed
against MCP implementations in early 2026 alone, most of them ordinary
software bugs — command injection, path traversal, missing auth — in code
that agents invoke with the user's credentials. The config file is the
first place to look, and the cheapest to fix.

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

No runtime dependencies; Python 3.10+.

## License

MIT
