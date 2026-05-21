"""
Pattern Scanner — Anti-patterns and architectural weakness detection.

Uses LLM reasoning to identify:
- Insecure default configurations
- Missing input validation
- Improper error handling (info leaks)
- Missing authentication/authorization checks
- Unsafe file operations
- Logging sensitive data
- Missing rate limiting
- CORS misconfigurations
"""

import os
import logging
from typing import Dict, Any, List
from pathlib import Path

from ..agents.base import BaseAgent, AgentContext

logger = logging.getLogger("codeguard.scanners.pattern")

CODE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go",
    ".rb", ".php", ".yaml", ".yml", ".json", ".toml",
}


class PatternScanner(BaseAgent):
    """Anti-pattern and architectural weakness scanner."""

    SYSTEM_PROMPT = """You are the Pattern Scanner Agent of CodeGuard AI.
Your job is to identify security anti-patterns and architectural weaknesses.

Focus on:
1. Missing input validation on user-facing endpoints
2. Improper error handling that leaks internal info
3. Missing authentication/authorization middleware
4. Unsafe file operations (upload, download, path handling)
5. Logging sensitive data (passwords, tokens, PII)
6. Missing rate limiting on public endpoints
7. CORS misconfigurations
8. Insecure defaults (debug mode, default credentials)
9. Missing security headers
10. Unsafe deserialization patterns

Be thorough but avoid false positives. Explain the security impact.
Respond with valid JSON."""

    async def scan(self, context: AgentContext) -> List[Dict]:
        """Scan for architectural security anti-patterns."""
        repo_path = context.repo_path
        findings = []
        
        # Analyze key architectural files
        logger.info("   Pattern: Analyzing architecture...")
        
        arch_files = self._find_architecture_files(repo_path)
        
        for filepath in arch_files[:15]:  # Limit LLM calls
            try:
                with open(filepath, "r", errors="ignore") as f:
                    content = f.read(12000)
                
                rel_path = os.path.relpath(filepath, repo_path)
                file_findings = await self._analyze_file(rel_path, content, context)
                findings.extend(file_findings)
            except Exception as e:
                logger.debug(f"Failed to analyze {filepath}: {e}")
        
        # Analyze project structure holistically
        structure_findings = await self._analyze_structure(repo_path, context)
        findings.extend(structure_findings)
        
        logger.info(f"   Pattern: Found {len(findings)} anti-patterns")
        return findings

    def _find_architecture_files(self, repo_path: str) -> List[str]:
        """Find files that define architecture and security boundaries."""
        arch_files = []
        ignore = {".git", "node_modules", "__pycache__", ".venv", "venv", "vendor"}
        
        priority_patterns = [
            "middleware", "auth", "login", "session", "security",
            "route", "api", "handler", "controller", "app",
            "server", "config", "settings", "docker", "nginx",
        ]
        
        for root, dirs, files in os.walk(repo_path):
            dirs[:] = [d for d in dirs if d not in ignore]
            
            for filename in files:
                ext = Path(filename).suffix.lower()
                if ext not in CODE_EXTENSIONS:
                    continue
                
                name_lower = filename.lower()
                root_lower = root.lower()
                
                # Prioritize security-relevant files
                if any(p in name_lower or p in root_lower for p in priority_patterns):
                    arch_files.insert(0, os.path.join(root, filename))
                else:
                    arch_files.append(os.path.join(root, filename))
        
        return arch_files

    async def _analyze_file(
        self, filepath: str, content: str, context: AgentContext
    ) -> List[Dict]:
        """Analyze a single file for security anti-patterns."""
        prompt = f"""Analyze this file for security anti-patterns:

## File: {filepath}
```
{content[:8000]}
```

Look for:
1. Missing input validation
2. Error handling that exposes internals
3. Missing auth checks
4. Unsafe operations
5. Security misconfigurations

For each issue found, respond as JSON array:
[{{
    "type": "anti_pattern_type",
    "severity": "critical|high|medium|low",
    "line": approximate line number,
    "code": "relevant code snippet",
    "description": "what the anti-pattern is",
    "security_impact": "what could go wrong",
    "recommendation": "how to fix it",
    "owasp": "OWASP category",
    "cwe": "CWE ID"
}}]

If no issues found, return: []"""

        result = await self.call_llm(
            [{"role": "user", "content": prompt}],
            context,
            response_format={"type": "json_object"},
        )
        
        try:
            parsed = result.get("parsed", [])
            if isinstance(parsed, dict):
                parsed = parsed.get("findings", parsed.get("issues", []))
            if isinstance(parsed, list):
                for f in parsed:
                    f["scanner"] = "pattern"
                    f["file"] = filepath
                    f["rule_id"] = f"PATTERN-{f.get('type', 'UNKNOWN').upper()}"
                    f["confidence"] = 0.75
                return parsed
        except Exception:
            pass
        return []

    async def _analyze_structure(
        self, repo_path: str, context: AgentContext
    ) -> List[Dict]:
        """Analyze project structure for architectural weaknesses."""
        # Check for common security misconfigurations
        findings = []
        
        # Check for missing security files
        security_files = {
            "SECURITY.md": "Security policy",
            ".github/SECURITY.md": "Security policy",
            "security.txt": "Security contact",
            ".well-known/security.txt": "Security contact",
        }
        
        for filepath, description in security_files.items():
            full_path = os.path.join(repo_path, filepath)
            if not os.path.exists(full_path):
                findings.append({
                    "type": "missing_security_file",
                    "scanner": "pattern",
                    "file": filepath,
                    "line": 0,
                    "severity": "low",
                    "rule_id": "PATTERN-MISSING-SECURITY-FILE",
                    "description": f"Missing {description} ({filepath})",
                    "security_impact": "No clear security reporting process",
                    "recommendation": f"Create {filepath} with security contact info",
                    "owasp": "A05:2021 - Security Misconfiguration",
                    "cwe": "CWE-16",
                    "confidence": 0.9,
                })
        
        # Check for Docker security
        dockerfile = os.path.join(repo_path, "Dockerfile")
        if os.path.exists(dockerfile):
            try:
                with open(dockerfile, "r") as f:
                    content = f.read()
                
                if "USER root" in content or "USER 0" in content:
                    findings.append({
                        "type": "docker_root_user",
                        "scanner": "pattern",
                        "file": "Dockerfile",
                        "line": 0,
                        "severity": "high",
                        "rule_id": "PATTERN-DOCKER-ROOT",
                        "description": "Docker container runs as root",
                        "security_impact": "Container breakout = full host access",
                        "recommendation": "Add USER non-root directive",
                        "owasp": "A05:2021 - Security Misconfiguration",
                        "cwe": "CWE-250",
                        "confidence": 0.95,
                    })
            except Exception:
                pass
        
        return findings
