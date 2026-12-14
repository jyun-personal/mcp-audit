import unittest

from mcp_audit.config_lint import lint_config
from mcp_audit.sarif import to_sarif

VULNERABLE = {
    "mcpServers": {
        "shell": {"command": "bash", "args": ["-c", "node server.js"]},
        "fs": {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
            "env": {"API_KEY": "sk-live-1234567890abcdef"},
        },
    }
}

SAFE = {
    "mcpServers": {
        "fs": {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.1.0", "./workspace"],
        }
    }
}


class SarifTests(unittest.TestCase):
    def setUp(self):
        self.log = to_sarif({".mcp.json": lint_config(VULNERABLE)})
        self.run = self.log["runs"][0]

    def test_top_level_shape(self):
        self.assertEqual(self.log["version"], "2.1.0")
        self.assertIn("$schema", self.log)
        driver = self.run["tool"]["driver"]
        self.assertEqual(driver["name"], "mcp-audit")
        self.assertTrue(driver["version"])

    def test_rules_match_results(self):
        rule_ids = {r["id"] for r in self.run["tool"]["driver"]["rules"]}
        result_ids = {r["ruleId"] for r in self.run["results"]}
        self.assertTrue(result_ids)
        self.assertEqual(result_ids, rule_ids)

    def test_critical_maps_to_error_with_high_security_severity(self):
        rules = {r["id"]: r for r in self.run["tool"]["driver"]["rules"]}
        self.assertEqual(rules["MCP004"]["defaultConfiguration"]["level"], "error")
        self.assertEqual(rules["MCP004"]["properties"]["security-severity"], "9.0")
        self.assertIn("asi05", rules["MCP004"]["properties"]["tags"])

    def test_result_location_and_fingerprint(self):
        for result in self.run["results"]:
            uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertEqual(uri, ".mcp.json")
            self.assertIn("mcpAudit/v1", result["partialFingerprints"])
            self.assertIn("Fix:", result["message"]["text"])

    def test_clean_config_produces_empty_results(self):
        log = to_sarif({".mcp.json": lint_config(SAFE)})
        self.assertEqual(log["runs"][0]["results"], [])
        self.assertEqual(log["runs"][0]["tool"]["driver"]["rules"], [])


if __name__ == "__main__":
    unittest.main()
