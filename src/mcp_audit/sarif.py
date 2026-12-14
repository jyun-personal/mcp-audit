"""SARIF 2.1.0 output for mcp-audit findings.

SARIF is the interchange format GitHub code scanning (and most other
security dashboards) ingest. Emitting it lets mcp-audit findings appear
in a repository's Security tab via the upload-sarif action, alongside
CodeQL and other scanners, instead of living only in CI logs.
"""

from __future__ import annotations

from . import __version__
from .findings import Finding, Severity

# SARIF result levels: none, note, warning, error.
_LEVELS = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}

# GitHub code scanning sorts by security-severity (0.0-10.0, CVSS-like).
_SECURITY_SEVERITY = {
    Severity.INFO: "1.0",
    Severity.LOW: "3.0",
    Severity.MEDIUM: "5.5",
    Severity.HIGH: "7.5",
    Severity.CRITICAL: "9.0",
}


def to_sarif(results: dict[str, list[Finding]]) -> dict:
    """Build a SARIF log from {config_path: [findings]}."""
    rules: dict[str, dict] = {}
    sarif_results: list[dict] = []

    for path, findings in results.items():
        for f in findings:
            if f.rule_id not in rules:
                rules[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.title.replace(" ", ""),
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.detail},
                    "help": {"text": f.remediation},
                    "defaultConfiguration": {"level": _LEVELS[f.severity]},
                    "properties": {
                        "tags": ["security", "mcp", f.owasp.lower()],
                        "security-severity": _SECURITY_SEVERITY[f.severity],
                    },
                }
            sarif_results.append({
                "ruleId": f.rule_id,
                "level": _LEVELS[f.severity],
                "message": {
                    "text": (
                        f"[{f.severity.value.upper()}] server '{f.server}': "
                        f"{f.title} ({f.owasp}). {f.detail} Fix: {f.remediation}"
                    )
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": path},
                    }
                }],
                "partialFingerprints": {
                    # Stable across runs so GitHub can deduplicate alerts
                    # instead of reopening them on every scan.
                    "mcpAudit/v1": f"{path}:{f.rule_id}:{f.server}",
                },
            })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "mcp-audit",
                    "version": __version__,
                    "informationUri": "https://github.com/jyun-personal/mcp-audit",
                    "rules": [rules[k] for k in sorted(rules)],
                }
            },
            "results": sarif_results,
        }],
    }
