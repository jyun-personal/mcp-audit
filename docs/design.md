# mcp-audit design notes

## Problem

An MCP client config is effectively a remote-code-execution manifest: it
names packages to fetch and run (`npx -y ...`), credentials to hand them
(`env`), filesystem scope (path arguments), and which tool calls skip human
confirmation (`alwaysAllow`). Developers copy these configs from READMEs and
blog posts, commit them to repos, and rarely re-read them. Attackers know
this: malicious MCP packages, rug-pull tool-description changes, and
auto-execution of project-defined servers in IDEs have all been observed.

## Threat model (config layer)

1. **Supply chain** — unpinned packages/images mean the code that runs
   tomorrow is whatever the registry serves tomorrow. (MCP001, MCP007, MCP009)
2. **Credential exposure** — literal secrets in configs leak via git history,
   dotfile sync, and screenshots; the server process also exposes them to
   every tool it offers. (MCP002, MCP008)
3. **Excessive agency** — auto-approved tools + broad filesystem scope turn
   a prompt injection into arbitrary file write/delete with no checkpoint.
   (MCP003, MCP005, MCP006)
4. **Opaque execution** — shell wrappers hide the real command and invite
   argument injection. (MCP004)

Mappings use the OWASP Top 10 for Agentic Applications (ASI01–ASI10) so
findings slot into existing AppSec reporting.

## Design choices

- **Read-only, never executes config content.** A scanner that runs the
  thing it scans is a liability.
- **Zero dependencies, stdlib only.** Security tooling should be trivial to
  audit and install in locked-down CI.
- **Exit codes + JSON** so it composes with CI, pre-commit, and other tools
  (SARIF planned).
- **Conservative rules.** Prefer a small set of high-confidence checks over
  noisy heuristics; every rule ships with a remediation, not just a warning.

## Planned layers

1. **Config linting** (done, v0.1).
2. **Tool-description integrity**: snapshot tool names/descriptions/schemas;
   diff on update to catch rug pulls and hidden Unicode instructions.
3. **Server source analysis**: Semgrep/taint rules for tool arguments
   reaching `exec`, filesystem, network, or SQL sinks in TS/Python servers.
4. **Live probes** (opt-in, own servers only): auth checks, SSRF surface,
   error-message information leaks.
