"""Static linting of MCP client configuration files.

MCP clients (Claude Desktop, Cursor, VS Code, Claude Code, ...) declare
servers in JSON configs such as ``claude_desktop_config.json``,
``.cursor/mcp.json`` or ``.vscode/mcp.json``. Those configs decide what code
runs on the developer's machine, with what credentials, and with how much
human approval. Several 2025-2026 MCP incidents trace back to config-level
choices: unpinned ``npx`` packages fetched at launch, secrets committed in
``env`` blocks, auto-approved tools, and shell commands wired straight into
the agent.

This module checks a parsed config against a small set of rules. It never
executes anything from the config; it only reads it.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

from .findings import Finding, Severity

# Env var names that almost certainly hold credentials.
_SECRET_NAME = re.compile(
    r"(api[_-]?key|secret|token|password|passwd|credential|private[_-]?key|auth)",
    re.IGNORECASE,
)
# Values that look like placeholders rather than real secrets.
_PLACEHOLDER = re.compile(
    r"^(\$\{.*\}|<.*>|your[-_ ].*|xxx+|changeme|placeholder|example.*|)$",
    re.IGNORECASE,
)
# A pinned npm package spec: name@1.2.3 (scoped or not). "latest" is not a pin.
_PINNED_NPM = re.compile(r"^(@[\w.-]+/)?[\w.-]+@\d+\.\d+\.\d+([-.+][\w.-]+)?$")
_SHELLS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
_DANGEROUS_FLAGS = {
    "--dangerously-skip-permissions",
    "--allow-all",
    "--allow-all-tools",
    "--yolo",
    "--no-sandbox",
    "--privileged",
}
# Runners that fetch and execute remote code at launch time.
_FETCH_RUNNERS = {"npx", "uvx", "pnpm", "yarn", "bunx", "pipx"}


def load_config(path: str | Path) -> dict[str, Any]:
    """Read and parse an MCP config file. Raises ValueError on bad JSON."""
    text = Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path}: top level must be a JSON object")
    return data


def extract_servers(config: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Return the server map from either common config shape.

    Claude Desktop / Cursor use ``mcpServers``; VS Code uses ``servers``.
    """
    for key in ("mcpServers", "servers"):
        servers = config.get(key)
        if isinstance(servers, dict):
            return {str(k): v for k, v in servers.items() if isinstance(v, dict)}
    return {}


def lint_config(config: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for name, server in extract_servers(config).items():
        findings.extend(_lint_server(name, server))
    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.server))
    return findings


def _lint_server(name: str, server: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    command = str(server.get("command", "")).strip()
    args = [str(a) for a in server.get("args", []) if isinstance(a, (str, int, float))]
    env = server.get("env", {}) if isinstance(server.get("env"), dict) else {}
    url = str(server.get("url", "")).strip()
    base = Path(command).name.lower() if command else ""

    # MCP001: unpinned package fetched and executed at launch.
    if base in _FETCH_RUNNERS:
        pkg = _first_package_arg(args)
        if pkg and not _PINNED_NPM.match(pkg):
            out.append(Finding(
                rule_id="MCP001",
                severity=Severity.HIGH,
                server=name,
                title="Unpinned package executed at launch",
                detail=(
                    f"'{base}' will fetch and run '{pkg}' with no version pin. "
                    "A compromised or typosquatted release runs automatically "
                    "the next time the client starts (supply-chain / rug-pull risk)."
                ),
                remediation="Pin an exact version, e.g. 'package@1.2.3', and review updates before bumping.",
                owasp="ASI04",
            ))

    # MCP002: literal secrets in env.
    for key, value in env.items():
        if _SECRET_NAME.search(str(key)) and isinstance(value, str) and not _PLACEHOLDER.match(value.strip()):
            out.append(Finding(
                rule_id="MCP002",
                severity=Severity.HIGH,
                server=name,
                title="Literal secret in config env",
                detail=(
                    f"Environment variable '{key}' contains a literal credential. "
                    "Config files get committed, synced and shared; the secret "
                    "also becomes visible to every tool the server exposes."
                ),
                remediation="Reference the secret from the OS keychain or a ${VAR} placeholder expanded outside the repo, and rotate any credential that was committed.",
                owasp="ASI03",
            ))

    # MCP003: auto-approved tools (no human in the loop).
    for field in ("alwaysAllow", "autoApprove", "always_allow"):
        allowed = server.get(field)
        if allowed:
            tools = ", ".join(str(t) for t in allowed) if isinstance(allowed, list) else str(allowed)
            out.append(Finding(
                rule_id="MCP003",
                severity=Severity.MEDIUM,
                server=name,
                title="Tools auto-approved without confirmation",
                detail=(
                    f"'{field}' pre-approves tool calls ({tools}). A prompt-injected "
                    "agent can invoke them with no human checkpoint."
                ),
                remediation="Remove auto-approval for tools that write, delete, send or execute; keep confirmation for state-changing calls.",
                owasp="ASI02",
            ))

    # MCP004: shell as the server command.
    if base in _SHELLS:
        out.append(Finding(
            rule_id="MCP004",
            severity=Severity.CRITICAL,
            server=name,
            title="Server command is a shell",
            detail=(
                f"The server launches via '{base}'. Shell wrappers hide what "
                "actually runs and make argument injection far more likely."
            ),
            remediation="Invoke the server binary directly with an explicit argument list.",
            owasp="ASI05",
        ))

    # MCP005: dangerous permission-bypass flags.
    bad_flags = [a for a in args if a.lower() in _DANGEROUS_FLAGS]
    if bad_flags:
        out.append(Finding(
            rule_id="MCP005",
            severity=Severity.CRITICAL,
            server=name,
            title="Permission-bypass flag in server args",
            detail=f"Arguments include {', '.join(bad_flags)}, disabling the client's safety checks for this server.",
            remediation="Remove the flag and scope the server's permissions to the minimum it needs.",
            owasp="ASI02",
        ))

    # MCP006: filesystem server rooted at / or home.
    if any(a in ("/", "~", "$HOME") for a in args):
        out.append(Finding(
            rule_id="MCP006",
            severity=Severity.HIGH,
            server=name,
            title="Server granted root/home filesystem access",
            detail="An argument grants access to '/' or the home directory, so a compromised or injected agent can read SSH keys, cloud credentials and every project on disk.",
            remediation="Scope filesystem servers to a single project directory.",
            owasp="ASI03",
        ))

    # MCP007: remote server over plaintext HTTP or with embedded credentials.
    if url:
        parsed = urlparse(url)
        if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
            out.append(Finding(
                rule_id="MCP007",
                severity=Severity.HIGH,
                server=name,
                title="Remote MCP server over plaintext HTTP",
                detail=f"'{url}' is not HTTPS; tool calls and any bearer tokens cross the network in cleartext and can be tampered with in transit.",
                remediation="Use an HTTPS endpoint.",
                owasp="ASI04",
            ))
        if parsed.username or parsed.password:
            out.append(Finding(
                rule_id="MCP008",
                severity=Severity.HIGH,
                server=name,
                title="Credentials embedded in server URL",
                detail="The server URL contains embedded credentials, which leak into logs, process lists and version control.",
                remediation="Move credentials to an Authorization header sourced from a secret store.",
                owasp="ASI03",
            ))

    # MCP009: docker run without a pinned image digest/tag.
    if base == "docker" and "run" in args:
        image = _docker_image(args)
        if image and "@sha256:" not in image and not re.search(r":[\w.-]+$", image):
            out.append(Finding(
                rule_id="MCP009",
                severity=Severity.MEDIUM,
                server=name,
                title="Unpinned container image",
                detail=f"'docker run' uses image '{image}' with no tag or digest, so the code that runs can change silently between launches.",
                remediation="Pin the image by digest (image@sha256:...) or at least an exact tag.",
                owasp="ASI04",
            ))

    return out


def _first_package_arg(args: Iterable[str]) -> str | None:
    """First non-flag argument after a fetch-runner command (the package)."""
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in ("-y", "--yes", "--quiet", "-q"):
            continue
        if arg.startswith("-"):
            # Flags like --package <name> consume the next value.
            if arg in ("--package", "-p"):
                skip_next = True
            continue
        return arg
    return None


def _docker_image(args: list[str]) -> str | None:
    """Best-effort extraction of the image name from `docker run` args."""
    flags_with_value = {"-e", "--env", "-v", "--volume", "--name", "--network", "-w", "--workdir"}
    i = args.index("run") + 1
    while i < len(args):
        arg = args[i]
        if arg in flags_with_value:
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        return arg
    return None
