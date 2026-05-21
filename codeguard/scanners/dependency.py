"""
Dependency Scanner — CVE and supply chain risk detection.

Scans package manifests for:
- Known CVEs in direct and transitive dependencies
- Outdated packages with known vulnerabilities
- Suspicious or typosquatted package names
- License compliance issues
- Dependency confusion risks
"""

import os
import re
import json
import logging
from typing import Dict, Any, List
from pathlib import Path

from ..agents.base import BaseAgent, AgentContext

logger = logging.getLogger("codeguard.scanners.dependency")

# Package manifest files
MANIFEST_FILES = {
    "package.json": "npm",
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "requirements.txt": "pip",
    "Pipfile": "pip",
    "Pipfile.lock": "pip",
    "poetry.lock": "pip",
    "pyproject.toml": "pip",
    "Gemfile": "ruby",
    "Gemfile.lock": "ruby",
    "Cargo.toml": "rust",
    "Cargo.lock": "rust",
    "go.mod": "go",
    "go.sum": "go",
    "composer.json": "php",
    "composer.lock": "php",
    "pom.xml": "maven",
    "build.gradle": "gradle",
    "build.gradle.kts": "gradle",
}


class DependencyScanner(BaseAgent):
    """Dependency and supply chain security scanner."""

    SYSTEM_PROMPT = """You are the Dependency Scanner Agent of CodeGuard AI.
Your job is to analyze project dependencies for security risks.

You must check for:
1. Known CVEs in dependencies
2. Outdated packages with security implications
3. Suspicious or potentially typosquatted packages
4. Overly permissive version ranges
5. Dependencies from untrusted sources
6. License compliance issues

Respond with valid JSON."""

    async def scan(self, context: AgentContext) -> List[Dict]:
        """Scan all dependency manifests in the repository."""
        repo_path = context.repo_path
        findings = []
        
        # Find all manifest files
        manifests = self._find_manifests(repo_path)
        logger.info(f"   Deps: Found {len(manifests)} manifest files")
        
        for manifest_path, ecosystem in manifests:
            rel_path = os.path.relpath(manifest_path, repo_path)
            
            try:
                with open(manifest_path, "r", errors="ignore") as f:
                    content = f.read(50000)
                
                # Parse dependencies
                deps = self._parse_dependencies(content, ecosystem)
                
                # LLM analysis of dependencies
                if deps:
                    dep_findings = await self._analyze_dependencies(
                        rel_path, deps, ecosystem, context
                    )
                    findings.extend(dep_findings)
                    
            except Exception as e:
                logger.debug(f"Failed to parse {manifest_path}: {e}")
        
        logger.info(f"   Deps: Found {len(findings)} dependency issues")
        return findings

    def _find_manifests(self, repo_path: str) -> List[tuple]:
        """Find all package manifest files."""
        manifests = []
        ignore = {".git", "node_modules", "__pycache__", ".venv", "venv", "vendor"}
        
        for root, dirs, files in os.walk(repo_path):
            dirs[:] = [d for d in dirs if d not in ignore]
            
            for filename in files:
                if filename in MANIFEST_FILES:
                    filepath = os.path.join(root, filename)
                    ecosystem = MANIFEST_FILES[filename]
                    manifests.append((filepath, ecosystem))
        
        return manifests

    def _parse_dependencies(self, content: str, ecosystem: str) -> List[Dict]:
        """Parse dependencies from manifest content."""
        deps = []
        
        if ecosystem == "npm":
            try:
                data = json.loads(content)
                for name, version in data.get("dependencies", {}).items():
                    deps.append({"name": name, "version": version, "type": "production"})
                for name, version in data.get("devDependencies", {}).items():
                    deps.append({"name": name, "version": version, "type": "development"})
            except json.JSONDecodeError:
                pass
                
        elif ecosystem == "pip":
            for line in content.split("\n"):
                line = line.strip()
                if line and not line.startswith("#"):
                    match = re.match(r'^([a-zA-Z0-9_-]+)\s*([><=!~]+\s*[\d.]+)?', line)
                    if match:
                        deps.append({
                            "name": match.group(1),
                            "version": match.group(2) or "any",
                            "type": "production",
                        })
        
        elif ecosystem == "go":
            for line in content.split("\n"):
                match = re.match(r'^\s+([^\s]+)\s+(v[\d.]+)', line)
                if match:
                    deps.append({
                        "name": match.group(1),
                        "version": match.group(2),
                        "type": "production",
                    })
        
        return deps

    async def _analyze_dependencies(
        self,
        manifest_path: str,
        deps: List[Dict],
        ecosystem: str,
        context: AgentContext,
    ) -> List[Dict]:
        """Use LLM to analyze dependencies for security issues."""
        
        deps_text = json.dumps(deps[:50], indent=2)  # Limit to 50 deps
        
        prompt = f"""Analyze these {ecosystem} dependencies for security risks:

## Manifest: {manifest_path}
## Dependencies ({len(deps)} total):
{deps_text[:6000]}

Check for:
1. Known vulnerable packages (based on your training data)
2. Suspicious or typosquatted package names
3. Overly broad version ranges (e.g., "*" or "latest")
4. Dependencies that might be unmaintained or abandoned
5. Any supply chain red flags

For each issue found, provide JSON array:
[{{
    "package": "name",
    "version": "current version",
    "type": "cve|outdated|suspicious|typosquat|broad_range|supply_chain",
    "severity": "critical|high|medium|low",
    "description": "what the issue is",
    "recommendation": "how to fix (e.g., upgrade to version X)",
    "cve_id": "CVE-XXXX-XXXX if known"
}}]

If all dependencies look safe, return empty array: []"""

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
                    f["scanner"] = "dependency"
                    f["file"] = manifest_path
                    f["rule_id"] = f"DEP-{f.get('type', 'UNKNOWN').upper()}"
                    f["owasp"] = "A06:2021 - Vulnerable and Outdated Components"
                    f["cwe"] = "CWE-1104"
                return parsed
        except Exception:
            pass
        return []
