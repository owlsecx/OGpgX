from __future__ import annotations

from typing import Any, Dict, Optional

from .rules_catalog import RULES, _r
from .severity import _SEV_PENALTY

def finding(rule_id: str, detail: str = "", evidence: str = "", target: str = "",
            line: int = 0, severity: Optional[str] = None) -> Dict[str, Any]:
    """Create a finding bound to a rule (severity can be overridden)."""
    r = RULES.get(rule_id) or _r("gpgconf", "info", rule_id, "", "", "")
    sev = severity if severity in _SEV_PENALTY else r["severity"]
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": r["title"], "detail": detail, "evidence": evidence,
        "fix": r["fix"], "cwe": r["cwe"], "mitre": r["mitre"],
        "target": target, "line": int(line or 0),
    }
