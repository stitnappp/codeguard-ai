"""
Planner Agent — Task decomposition and prioritization.

This agent analyzes the target repository structure and:
1. Identifies high-risk areas (auth, crypto, network, data handling)
2. Prioritizes scan targets based on risk scoring
3. Creates execution plan for scanner agents
4. Estimates token budget for the audit

Heavy token consumer: reads file tree + key files to build understanding.
"""

import os
import logging
from typing import Dict, Any, List
from pathlib import Path

from .base import BaseAgent, AgentContext

logger = logging.getLogger("codeguard.planner")

# File extensions we analyze
CODE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rs",
    ".rb", ".php", ".c", ".cpp", ".h", ".hpp", ".cs", ".swift",
    ".kt", ".scala", ".sh", ".bash", ".yaml", ".yml", ".json",
    ".toml", ".ini", ".cfg", ".conf", ".env", ".dockerfile",
}

# High-risk patterns that need deeper analysis
HIGH_RISK_PATTERNS = [
    "auth", "login", "session", "token", "jwt", "oauth",
    "password", "secret", "key", "crypt", "hash", "sign",
    "sql", "query", "database", "db", "orm",
    "exec", "eval", "system", "spawn", "shell",
    "upload", "download", "file", "path", "dir",
    "cookie", "header", "request", "response", "http",
    "admin", "root", "sudo", "permission", "role",
]


class PlannerAgent(BaseAgent):
    """Decomposes audit tasks and creates execution plans."""

    SYSTEM_PROMPT = """You are the Planner Agent of CodeGuard AI, a security audit system.
Your job is to analyze a repository's structure and create an optimal scanning plan.

You must:
1. Identify the programming languages and frameworks used
2. Locate high-risk code areas (authentication, cryptography, data handling, network)
3. Prioritize files and directories for scanning
4. Estimate the complexity and token budget needed
5. Create a structured execution plan for the scanner agents

Always respond with valid JSON."""

    async def execute(self, context: AgentContext) -> AgentContext:
        """Analyze repo structure and create scanning plan."""
        repo_path = context.repo_path
        
        # Collect repository structure
        file_tree = self._build_file_tree(repo_path)
        high_risk_files = self._identify_high_risk(file_tree)
        languages = self._detect_languages(file_tree)
        
        # Read key files for context (config, entry points, auth)
        key_file_contents = await self._read_key_files(repo_path, file_tree)
        
        # Ask LLM to create the optimal scanning plan
        prompt = f"""Analyze this repository for a security audit:

## Repository Structure
```
{file_tree[:8000]}
```

## Detected Languages
{', '.join(languages)}

## High-Risk Files Identified
{chr(10).join(high_risk_files[:50])}

## Key File Contents
{key_file_contents[:6000]}

Create a detailed scanning plan as JSON:
{{
    "project_type": "description of what this project is",
    "frameworks": ["list of frameworks detected"],
    "risk_areas": [
        {{"path": "file/dir path", "risk_level": "critical|high|medium|low", "reason": "why"}}
    ],
    "scan_priority": ["ordered list of paths to scan first"],
    "estimated_complexity": "low|medium|high|critical",
    "recommended_depth": "quick|standard|deep",
    "special_attention": ["specific patterns to look for in this codebase"],
    "token_budget_estimate": {{
        "quick_scan": 200000,
        "deep_audit": 2000000,
        "full_pipeline": 5000000
    }}
}}"""

        result = await self.call_llm(
            [{"role": "user", "content": prompt}],
            context,
            response_format={"type": "json_object"},
        )
        
        context.metadata["plan"] = result.get("parsed", {})
        context.metadata["file_tree"] = file_tree
        context.metadata["languages"] = languages
        context.metadata["high_risk_files"] = high_risk_files
        
        logger.info(f"   Plan created: {len(high_risk_files)} high-risk areas identified")
        return context

    def _build_file_tree(self, repo_path: str, max_depth: int = 8) -> str:
        """Build a text representation of the file tree."""
        lines = []
        ignore = {".git", "node_modules", "__pycache__", ".venv", "venv", 
                  "vendor", "dist", "build", ".next", ".nuxt", "target"}
        
        for root, dirs, files in os.walk(repo_path):
            # Skip ignored directories
            dirs[:] = [d for d in dirs if d not in ignore]
            
            depth = root.replace(repo_path, "").count(os.sep)
            if depth > max_depth:
                dirs.clear()
                continue
            
            indent = "  " * depth
            rel_path = os.path.relpath(root, repo_path)
            basename = os.path.basename(root) or rel_path
            lines.append(f"{indent}{basename}/")
            
            sub_indent = "  " * (depth + 1)
            for f in sorted(files):
                ext = Path(f).suffix.lower()
                marker = " ⚠" if ext in CODE_EXTENSIONS else ""
                lines.append(f"{sub_indent}{f}{marker}")
        
        return "\n".join(lines)

    def _identify_high_risk(self, file_tree: str) -> List[str]:
        """Identify files/paths that match high-risk patterns."""
        high_risk = []
        for line in file_tree.split("\n"):
            lower = line.lower().strip()
            for pattern in HIGH_RISK_PATTERNS:
                if pattern in lower:
                    # Extract the path from the line
                    path = line.strip().lstrip("│├└─ ").rstrip("⚠ ")
                    if path and path not in high_risk:
                        high_risk.append(path)
                    break
        return high_risk

    def _detect_languages(self, file_tree: str) -> List[str]:
        """Detect programming languages from file extensions."""
        ext_to_lang = {
            ".py": "Python", ".js": "JavaScript", ".ts": "TypeScript",
            ".jsx": "React/JSX", ".tsx": "React/TSX", ".java": "Java",
            ".go": "Go", ".rs": "Rust", ".rb": "Ruby", ".php": "PHP",
            ".c": "C", ".cpp": "C++", ".cs": "C#", ".swift": "Swift",
            ".kt": "Kotlin", ".scala": "Scala",
        }
        found = set()
        for ext, lang in ext_to_lang.items():
            if ext in file_tree:
                found.add(lang)
        return list(found) or ["Unknown"]

    async def _read_key_files(self, repo_path: str, file_tree: str) -> str:
        """Read contents of key configuration and entry point files."""
        key_patterns = [
            "package.json", "requirements.txt", "Pipfile", "Cargo.toml",
            "go.mod", "Gemfile", "composer.json", "pom.xml", "build.gradle",
            ".env.example", "docker-compose.yml", "Dockerfile",
            "config.py", "config.js", "config.yaml", "settings.py",
            "app.py", "main.py", "index.js", "server.py", "manage.py",
            "middleware.py", "auth.py", "routes.py", "api.py",
        ]
        
        contents = []
        for pattern in key_patterns:
            for line in file_tree.split("\n"):
                if pattern in line:
                    filepath = os.path.join(repo_path, pattern)
                    if os.path.isfile(filepath):
                        try:
                            with open(filepath, "r", errors="ignore") as f:
                                content = f.read(3000)  # First 3KB
                            contents.append(f"--- {pattern} ---\n{content}\n")
                        except Exception:
                            pass
                    break
        
        return "\n".join(contents) if contents else "No key files found"
