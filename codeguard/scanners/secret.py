"""
Secret Scanner — Hardcoded credentials and API key detection.

Uses entropy analysis + LLM reasoning to detect:
- API keys and tokens
- Database credentials
- Private keys and certificates
- Cloud provider credentials
- JWT secrets
- OAuth client secrets
"""

import os
import re
import math
import logging
from typing import Dict, Any, List
from pathlib import Path

from ..agents.base import BaseAgent, AgentContext

logger = logging.getLogger("codeguard.scanners.secret")

# High-entropy string patterns
SECRET_PATTERNS = {
    "aws_key": {
        "pattern": r'(?i)(AKIA[0-9A-Z]{16})',
        "severity": "critical",
        "type": "aws_access_key",
    },
    "aws_secret": {
        "pattern": r'(?i)(aws_secret_access_key|aws_secret)\s*[=:]\s*["\']?([A-Za-z0-9/+=]{40})',
        "severity": "critical",
        "type": "aws_secret_key",
    },
    "github_token": {
        "pattern": r'(ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})',
        "severity": "critical",
        "type": "github_token",
    },
    "private_key": {
        "pattern": r'-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',
        "severity": "critical",
        "type": "private_key",
    },
    "generic_secret": {
        "pattern": r'(?i)(secret|api_key|apikey|access_token|auth_token|password|passwd)\s*[=:]\s*["\']([A-Za-z0-9+/=_\-]{16,})["\']',
        "severity": "high",
        "type": "hardcoded_secret",
    },
    "jwt_token": {
        "pattern": r'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+',
        "severity": "high",
        "type": "jwt_token",
    },
    "slack_token": {
        "pattern": r'xox[baprs]-[0-9A-Za-z-]+',
        "severity": "high",
        "type": "slack_token",
    },
    "stripe_key": {
        "pattern": r'(sk_live|pk_live|sk_test|pk_test)_[0-9a-zA-Z]{24,}',
        "severity": "high",
        "type": "stripe_key",
    },
    "connection_string": {
        "pattern": r'(?i)(mongodb|postgres|mysql|redis|amqp)://[^\s"\']+',
        "severity": "high",
        "type": "connection_string",
    },
    "ip_with_port": {
        "pattern": r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d{2,5}\b',
        "severity": "medium",
        "type": "hardcoded_ip",
    },
}

# Files to skip
SKIP_FILES = {
    ".git", "node_modules", "__pycache__", ".venv", "venv",
    "vendor", "dist", "build", ".next", ".nuxt", "target",
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
}

# Extensions to scan
SCAN_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb",
    ".php", ".env", ".yaml", ".yml", ".json", ".toml", ".ini",
    ".cfg", ".conf", ".sh", ".bash", ".xml", ".properties",
}


class SecretScanner(BaseAgent):
    """Secret and credential detection scanner."""

    SYSTEM_PROMPT = """You are the Secret Scanner Agent of CodeGuard AI.
Your job is to detect hardcoded secrets, credentials, and sensitive data in code.

Look for:
1. API keys, tokens, and secrets (even if they look like placeholders)
2. Database credentials
3. Private keys and certificates
4. Cloud provider credentials
5. Anything that should be in environment variables, not code

Important: Distinguish between REAL secrets and:
- Placeholder/example values (e.g., "your-api-key-here")
- Test fixtures and mocks
- Documentation examples

Respond with valid JSON."""

    async def scan(self, context: AgentContext) -> List[Dict]:
        """Scan for hardcoded secrets."""
        repo_path = context.repo_path
        findings = []
        
        # Phase 1: Regex + entropy scan
        logger.info("   Secret: Running pattern + entropy scan...")
        pattern_findings = self._regex_scan(repo_path)
        findings.extend(pattern_findings)
        
        # Phase 2: LLM analysis of suspicious files
        logger.info("   Secret: Running AI analysis on suspicious files...")
        suspicious_files = self._find_suspicious_files(repo_path)
        
        for filepath in suspicious_files[:10]:  # Limit LLM calls
            try:
                with open(filepath, "r", errors="ignore") as f:
                    content = f.read(10000)
                
                rel_path = os.path.relpath(filepath, repo_path)
                ai_findings = await self._llm_scan(rel_path, content, context)
                findings.extend(ai_findings)
            except Exception:
                pass
        
        logger.info(f"   Secret: Found {len(findings)} potential secrets")
        return findings

    def _regex_scan(self, repo_path: str) -> List[Dict]:
        """Pattern-based secret detection."""
        findings = []
        
        for root, dirs, files in os.walk(repo_path):
            dirs[:] = [d for d in dirs if d not in SKIP_FILES]
            
            for filename in files:
                ext = Path(filename).suffix.lower()
                if ext not in SCAN_EXTENSIONS and filename not in (".env", ".env.local", ".env.production"):
                    continue
                
                filepath = os.path.join(root, filename)
                rel_path = os.path.relpath(filepath, repo_path)
                
                try:
                    with open(filepath, "r", errors="ignore") as f:
                        for line_num, line in enumerate(f, 1):
                            for secret_type, config in SECRET_PATTERNS.items():
                                matches = re.finditer(config["pattern"], line)
                                for match in matches:
                                    value = match.group(0)
                                    
                                    # Skip obvious placeholders
                                    if self._is_placeholder(value):
                                        continue
                                    
                                    # Check entropy
                                    entropy = self._calculate_entropy(value)
                                    
                                    findings.append({
                                        "type": config["type"],
                                        "scanner": "secret",
                                        "file": rel_path,
                                        "line": line_num,
                                        "code": self._mask_secret(line.strip()[:200]),
                                        "severity": config["severity"],
                                        "rule_id": f"SECRET-{secret_type.upper()}",
                                        "owasp": "A07:2021 - Identification and Authentication Failures",
                                        "cwe": "CWE-798",
                                        "confidence": min(0.5 + (entropy / 10), 0.95),
                                        "entropy": round(entropy, 2),
                                        "description": f"Potential {config['type']} detected (entropy: {entropy:.1f})",
                                    })
                except Exception:
                    pass
        
        return findings

    async def _llm_scan(
        self, filepath: str, content: str, context: AgentContext
    ) -> List[Dict]:
        """LLM-based secret detection for nuanced cases."""
        prompt = f"""Analyze this file for hardcoded secrets and sensitive data:

## File: {filepath}
```
{content[:8000]}
```

Look for:
1. Real API keys, tokens, passwords (not placeholders)
2. Database connection strings with credentials
3. Private keys or certificates
4. Any sensitive data that should be in env vars

IMPORTANT: Flag ONLY real secrets, not:
- Example/placeholder values
- Test data
- Documentation samples

Respond as JSON array:
[{{
    "type": "secret type",
    "line": approximate line number,
    "severity": "critical|high|medium",
    "description": "what this secret is for",
    "is_real_secret": true/false,
    "confidence": 0.0-1.0
}}]"""

        result = await self.call_llm(
            [{"role": "user", "content": prompt}],
            context,
            response_format={"type": "json_object"},
        )
        
        try:
            parsed = result.get("parsed", [])
            if isinstance(parsed, dict):
                parsed = parsed.get("secrets", parsed.get("findings", []))
            if isinstance(parsed, list):
                for f in parsed:
                    if f.get("is_real_secret", False):
                        f["scanner"] = "secret_ai"
                        f["file"] = filepath
                        f["rule_id"] = "SECRET-AI"
                        f["owasp"] = "A07:2021 - Identification and Authentication Failures"
                        f["cwe"] = "CWE-798"
                return [f for f in parsed if f.get("is_real_secret", False)]
        except Exception:
            pass
        return []

    def _find_suspicious_files(self, repo_path: str) -> List[str]:
        """Find files that might contain secrets."""
        suspicious = []
        suspicious_names = {
            ".env", ".env.local", ".env.production", ".env.staging",
            "config.json", "config.yaml", "config.yml", "settings.json",
            "credentials", "secrets", "auth", "keys",
        }
        
        for root, dirs, files in os.walk(repo_path):
            dirs[:] = [d for d in dirs if d not in SKIP_FILES]
            
            for filename in files:
                name_lower = filename.lower()
                if any(s in name_lower for s in suspicious_names):
                    suspicious.append(os.path.join(root, filename))
        
        return suspicious

    def _calculate_entropy(self, string: str) -> float:
        """Calculate Shannon entropy of a string."""
        if not string:
            return 0
        
        prob = [float(string.count(c)) / len(string) for c in set(string)]
        return -sum(p * math.log2(p) for p in prob)

    def _is_placeholder(self, value: str) -> bool:
        """Check if a value is likely a placeholder."""
        placeholders = [
            "your-api-key", "xxx", "example", "test", "dummy",
            "placeholder", "changeme", "TODO", "FIXME", "REPLACE",
            "INSERT_YOUR", "PUT_YOUR", "ADD_YOUR",
        ]
        lower = value.lower()
        return any(p.lower() in lower for p in placeholders)

    def _mask_secret(self, text: str) -> str:
        """Mask secret values in text for safe display."""
        # Mask anything that looks like a key/token
        text = re.sub(
            r'([A-Za-z0-9+/=_-]{8})([A-Za-z0-9+/=_-]{4,})([A-Za-z0-9+/=_-]{4})',
            r'\1***\3',
            text,
        )
        return text
