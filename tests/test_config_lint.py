import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_audit.config_lint import extract_servers, lint_config  # noqa: E402
from mcp_audit.findings import Severity  # noqa: E402


def rules(config):
    return {f.rule_id for f in lint_config(config)}


class TestExtractServers(unittest.TestCase):
    def test_claude_shape(self):
        cfg = {"mcpServers": {"a": {"command": "x"}}}
        self.assertEqual(list(extract_servers(cfg)), ["a"])

    def test_vscode_shape(self):
        cfg = {"servers": {"b": {"url": "https://example.com/mcp"}}}
        self.assertEqual(list(extract_servers(cfg)), ["b"])

    def test_empty(self):
        self.assertEqual(extract_servers({}), {})


class TestRules(unittest.TestCase):
    def test_unpinned_npx(self):
        cfg = {"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]}}}
        self.assertIn("MCP001", rules(cfg))

    def test_pinned_npx_is_clean(self):
        cfg = {"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.2.3", "/home/user/project"]}}}
        self.assertNotIn("MCP001", rules(cfg))

    def test_literal_secret(self):
        cfg = {"mcpServers": {"gh": {"command": "server", "env": {"GITHUB_TOKEN": "ghp_real-looking-value"}}}}
        self.assertIn("MCP002", rules(cfg))

    def test_placeholder_secret_is_clean(self):
        cfg = {"mcpServers": {"gh": {"command": "server", "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}}}}
        self.assertNotIn("MCP002", rules(cfg))

    def test_auto_approve(self):
        cfg = {"mcpServers": {"db": {"command": "server", "alwaysAllow": ["query", "execute"]}}}
        self.assertIn("MCP003", rules(cfg))

    def test_shell_command_is_critical(self):
        cfg = {"mcpServers": {"x": {"command": "bash", "args": ["-c", "node server.js"]}}}
        findings = lint_config(cfg)
        self.assertIn("MCP004", {f.rule_id for f in findings})
        self.assertEqual(findings[0].severity, Severity.CRITICAL)

    def test_dangerous_flag(self):
        cfg = {"mcpServers": {"x": {"command": "server", "args": ["--dangerously-skip-permissions"]}}}
        self.assertIn("MCP005", rules(cfg))

    def test_root_filesystem_access(self):
        cfg = {"mcpServers": {"fs": {"command": "server-filesystem", "args": ["/"]}}}
        self.assertIn("MCP006", rules(cfg))

    def test_http_remote(self):
        cfg = {"servers": {"remote": {"url": "http://mcp.example.com/sse"}}}
        self.assertIn("MCP007", rules(cfg))

    def test_localhost_http_is_clean(self):
        cfg = {"servers": {"local": {"url": "http://localhost:8080/mcp"}}}
        self.assertNotIn("MCP007", rules(cfg))

    def test_credentials_in_url(self):
        cfg = {"servers": {"remote": {"url": "https://user:pass@mcp.example.com/sse"}}}
        self.assertIn("MCP008", rules(cfg))

    def test_unpinned_docker_image(self):
        cfg = {"mcpServers": {"x": {"command": "docker", "args": ["run", "-i", "--rm", "mcp/server"]}}}
        self.assertIn("MCP009", rules(cfg))

    def test_pinned_docker_image_is_clean(self):
        cfg = {"mcpServers": {"x": {"command": "docker", "args": ["run", "-i", "--rm", "mcp/server:1.0.0"]}}}
        self.assertNotIn("MCP009", rules(cfg))

    def test_clean_config_has_no_findings(self):
        cfg = {
            "mcpServers": {
                "filesystem": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem@1.2.3", "/home/user/project"],
                    "env": {"LOG_LEVEL": "info"},
                }
            }
        }
        self.assertEqual(lint_config(cfg), [])


if __name__ == "__main__":
    unittest.main()
