"""
SAST Scanner — Static Application Security Testing.

Uses AST parsing + LLM analysis to detect code-level vulnerabilities:
- SQL Injection
- Cross-Site Scripting (XSS)
- Command Injection
- Path Traversal
- Insecure Deserialization
- Buffer Overflows
- Race Conditions
- Insecure Random Number Generation
"""

import os
import re
import logging
from typing import Dict, Any, List
from pathlib import Path

from ..agents.base import BaseAgent, AgentContext

logger = logging.getLogger("codeguard.scanners.sast")

# Regex patterns for common vulnerability indicators
VULN_PATTERNS = {
    "sql_injection": {
        "patterns": [
            r'(?i)(execute|cursor\.execute|query)\s*\(\s*["\'].*%s',
            r'(?i)(execute|cursor\.execute|query)\s*\(\s*f["\']',
            r'(?i)(execute|cursor\.execute|query)\s*\(\s*["\'].*\+',
            r'(?i)(execute|cursor\.execute|query)\s*\(\s*["\'].*\.format',
            r'(?i)(SELECT|INSERT|UPDATE|DELETE).*\+.*request\.',
        ],
        "severity": "critical",
        "owasp": "A03:2021 - Injection",
        "cwe": "CWE-89",
    },
    "command_injection": {
        "patterns": [
            r'(?i)(os\.system|os\.popen|subprocess\.call|subprocess\.run|subprocess\.Popen)\s*\(',
            r'(?i)(exec|eval|compile)\s*\(',
            r'(?i)child_process\.(exec|spawn|execSync)',
        ],
        "severity": "critical",
        "owasp": "A03:2021 - Injection",
        "cwe": "CWE-78",
    },
    "xss": {
        "patterns": [
            r'(?i)innerHTML\s*=',
            r'(?i)document\.write\s*\(',
            r'(?i)dangerouslySetInnerHTML',
            r'(?i)\|\s*safe\b',  # Jinja2 unescaped
            r'(?i){!!.*!!}',  # Blade unescaped
        ],
        "severity": "high",
        "owasp": "A03:2021 - Injection",
        "cwe": "CWE-79",
    },
    "path_traversal": {
        "patterns": [
            r'(?i)(open|read|readFile|readFileSync)\s*\(.*\.\.\/',
            r'(?i)(send_file|send_from_directory)\s*\(',
            r'(?i)path\.join\s*\(.*request\.',
        ],
        "severity": "high",
        "owasp": "A01:2021 - Broken Access Control",
        "cwe": "CWE-22",
    },
    "hardcoded_password": {
        "patterns": [
            r'(?i)(password|passwd|pwd)\s*=\s*["\'][^"\']{4,}["\']',
            r'(?i)(secret|api_key|apikey|access_key)\s*=\s*["\'][^"\']{8,}["\']',
        ],
        "severity": "high",
        "owasp": "A07:2021 - Identification and Authentication Failures",
        "cwe": "CWE-798",
    },
    "insecure_random": {
        "patterns": [
            r'(?i)(random\.random|Math\.random|rand\(\))',
            r'(?i)(random\.randint|random\.choice)',
        ],
        "severity": "medium",
        "owasp": "A02:2021 - Cryptographic Failures",
        "cwe": "CWE-330",
    },
    "weak_crypto": {
        "patterns": [
            r'(?i)(MD5|SHA1|DES|RC4|ECB)\b',
            r'(?i)hashlib\.md5',
            r'(?i)hashlib\.sha1',
        ],
        "severity": "medium",
        "owasp": "A02:2021 - Cryptographic Failures",
        "cwe": "CWE-327",
    },
    "debug_enabled": {
        "patterns": [
            r'(?i)DEBUG\s*=\s*True',
            r'(?i)debug\s*:\s*true',
            r'(?i)ALLOWED_HOSTS\s*=\s*\[.*\*.*\]',
        ],
        "severity": "medium",
        "owasp": "A05:2021 - Security Misconfiguration",
        "cwe": "CWE-489",
    },
}


class SASTScanner(BaseAgent):
    """Static Application Security Testing scanner."""

    SYSTEM_PROMPT = """You are the SAST Scanner Agent of CodeGuard AI.
Your job is to detect code-level security vulnerabilities through static analysis.

You receive file contents and must identify:
1. Injection vulnerabilities (SQL, command, LDAP, etc.)
2. Cross-site scripting (XSS)
3. Path traversal
4. Insecure cryptographic usage
5. Authentication/authorization flaws
6. Any other security anti-patterns

Be precise. Explain WHY each finding is a vulnerability.
Respond with JSON array of findings."""

    async def scan(self, context: AgentContext) -> List[Dict]:
        """Scan repository for SAST vulnerabilities."""
        repo_path = context.repo_path
        findings = []
        
        # Phase 1: Regex-based quick scan
        logger.info("   SAST: Running pattern-based scan...")
        pattern_findings = self._regex_scan(repo_path)
        findings.extend(pattern_findings)
        
        # Phase 2: LLM-based deep scan on high-risk files
        logger.info("   SAST: Running AI-assisted deep scan...")
        high_risk_files = context.metadata.get("high_risk_files", [])[:20]
        
        for filepath in high_risk_files:
            full_path = os.path.join(repo_path, filepath)
            if os.path.isfile(full_path):
                try:
                    with open(full_path, "r", errors="ignore") as f:
                        content = f.read(15000)
                    
                    ai_findings = await self._llm_scan(filepath, content, context)
                    findings.extend(ai_findings)
                except Exception as e:
                    logger.debug(f"Failed to scan {filepath}: {e}")
        
        logger.info(f"   SAST: Found {len(findings)} potential vulnerabilities")
        return findings

    def _regex_scan(self, repo_path: str) -> List[Dict]:
        """Fast regex-based scan for known vulnerability patterns."""
        findings = []
        code_exts = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php"}
        ignore = {".git", "node_modules", "__pycache__", ".venv", "venv", "vendor"}
        
        for root, dirs, files in os.walk(repo_path):
            dirs[:] = [d for d in dirs if d not in ignore]
            
            for filename in files:
                ext = Path(filename).suffix.lower()
                if ext not in code_exts:
                    continue
                
                filepath = os.path.join(root, filename)
                rel_path = os.path.relpath(filepath, repo_path)
                
                try:
                    with open(filepath, "r", errors="ignore") as f:
                        for line_num, line in enumerate(f, 1):
                            for vuln_type, config in VULN_PATTERNS.items():
                                for pattern in config["patterns"]:
                                    if re.search(pattern, line):
                                        findings.append({
                                            "type": vuln_type,
                                            "scanner": "sast",
                                            "file": rel_path,
                                            "line": line_num,
                                            "code": line.strip()[:200],
                                            "severity": config["severity"],
                                            "owasp": config["owasp"],
                                            "cwe": config["cwe"],
                                            "rule_id": f"SAST-{vuln_type.upper()}",
                                            "confidence": 0.7,
                                            "description": f"Potential {vuln_type.replace('_', ' ')} detected",
                                        })
                                        break  # One match per pattern per line
                except Exception:
                    pass
        
        return findings

    async def _llm_scan(
        self, filepath: str, content: str, context: AgentContext
    ) -> List[Dict]:
        """LLM-based deep analysis of a single file."""
        prompt = f"""Analyze this file for security vulnerabilities:

## File: {filepath}
```
{content[:10000]}
```

Find ALL security issues. For each, provide:
- type: vulnerability type
- severity: critical|high|medium|low
- line: approximate line number
- code: the vulnerable code snippet
- description: why this is a vulnerability
- owasp: OWASP category
- cwe: CWE ID

Respond as JSON array: [{{"type": "...", "severity": "...", ...}}]
If no issues found, return empty array: []"""

        result = await self.call_llm(
            [{"role": "user", "content": prompt}],
            context,
            response_format={"type": "json_object"},
        )
        
        try:
            parsed = result.get("parsed", [])
            if isinstance(parsed, dict):
                parsed = parsed.get("findings", parsed.get("vulnerabilities", []))
            if isinstance(parsed, list):
                for f in parsed:
                    f["scanner"] = "sast_ai"
                    f["file"] = filepath
                    f["confidence"] = 0.85
                return parsed
        except Exception:
            pass
        return []
