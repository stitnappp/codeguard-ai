"""
Fixer Agent — Automated vulnerability fix generation.

Generates context-aware patches for each verified finding:
1. Reads the vulnerable code and surrounding context
2. Understands the codebase patterns and style
3. Generates a fix that maintains functionality
4. Validates the fix doesn't introduce new issues
5. Produces PR-ready diffs with explanations

Heavy token consumer: needs full file context + codebase understanding per fix.
"""

import json
import logging
import difflib
from typing import Dict, Any, List

from .base import BaseAgent, AgentContext

logger = logging.getLogger("codeguard.fixer")


class FixerAgent(BaseAgent):
    """Generates automated fixes for security vulnerabilities."""

    SYSTEM_PROMPT = """You are the Fixer Agent of CodeGuard AI.
Your job is to generate secure, production-ready code fixes.

Rules:
1. Fixes must be minimal — change only what's necessary
2. Preserve existing functionality and code style
3. Use the framework's built-in security features when available
4. Add comments explaining the security fix
5. Include test suggestions to verify the fix

Always provide fixes as unified diff format when possible.
Always respond with valid JSON."""

    async def execute(self, context: AgentContext) -> AgentContext:
        """Generate fixes for all verified findings."""
        analysis = context.analysis
        
        if not analysis:
            logger.info("   No findings to fix")
            return context
        
        # Filter to only true positives and high-priority findings
        fixable = [
            f for f in analysis
            if f.get("verdict") in ("true_positive", "likely_true_positive")
            and f.get("final_severity") in ("critical", "high", "medium")
        ]
        
        if not fixable:
            logger.info("   No fixable findings")
            return context
        
        logger.info(f"   Generating fixes for {len(fixable)} findings...")
        
        fixes = []
        for i, finding in enumerate(fixable[:10]):  # Limit to top 10
            logger.info(f"   Fix {i + 1}/{min(len(fixable), 10)}: {finding.get('type', 'unknown')}")
            
            fix = await self._generate_fix(finding, context)
            if fix:
                fixes.append(fix)
        
        context.fixes = fixes
        logger.info(f"   Generated {len(fixes)} fixes")
        return context

    async def _generate_fix(
        self, finding: Dict, context: AgentContext
    ) -> Dict[str, Any]:
        """Generate a fix for a single finding."""
        repo_path = context.repo_path
        
        # Read the vulnerable file
        file_path = finding.get("file", "")
        if not file_path:
            return {}
        
        try:
            import os
            full_path = os.path.join(repo_path, file_path)
            with open(full_path, "r", errors="ignore") as f:
                file_content = f.read()
        except FileNotFoundError:
            return {}
        
        # Read surrounding context (±50 lines around the finding)
        line_num = finding.get("line", 0)
        lines = file_content.split("\n")
        start = max(0, line_num - 50)
        end = min(len(lines), line_num + 50)
        context_lines = "\n".join(lines[start:end])
        
        # Multi-turn fix generation
        # Turn 1: Understand the vulnerability
        analysis_prompt = f"""Analyze this security vulnerability and plan a fix:

## Finding
{json.dumps(finding, indent=2, default=str)[:3000]}

## Vulnerable Code Context (lines {start}-{end})
```
{context_lines[:6000]}
```

## Full File
```
{file_content[:8000]}
```

Provide:
1. Root cause analysis
2. What the code is trying to do (functionality)
3. How to fix it while preserving functionality
4. Any edge cases to consider

Respond as JSON:
{{
    "root_cause": "description",
    "functionality": "what the code does",
    "fix_strategy": "how to fix",
    "edge_cases": ["list"],
    "fix_type": "code_change|config_change|dependency_update|architecture_change"
}}"""

        # Turn 2: Generate the actual fix code
        fix_prompt = f"""Now generate the actual code fix. Provide:

1. The exact code changes as a unified diff
2. A test case to verify the fix
3. Any configuration changes needed

Respond as JSON:
{{
    "diff": "unified diff format",
    "fixed_code_snippet": "the fixed code section",
    "test_suggestion": "test code to verify",
    "config_changes": "any config changes needed",
    "explanation": "plain English explanation for the PR description"
}}"""

        # Turn 3: Validate the fix
        validate_prompt = """Review your fix:
1. Does it maintain the original functionality?
2. Could it introduce new vulnerabilities?
3. Is it consistent with the codebase style?
4. Are there better approaches?

If the fix needs changes, provide the corrected version.
Respond as JSON:
{{
    "valid": true,
    "improvements": ["list of improvements made"],
    "final_diff": "final unified diff",
    "confidence": 0.0-1.0
}}"""

        responses = await self.call_llm_multi_turn(
            analysis_prompt,
            [fix_prompt, validate_prompt],
            context,
        )
        
        try:
            final = responses[-1].get("parsed", {})
            if isinstance(final, str):
                final = json.loads(final)
            
            return {
                "finding": finding,
                "fix": final,
                "file": file_path,
                "line": line_num,
            }
        except (json.JSONDecodeError, KeyError):
            return {
                "finding": finding,
                "fix": {"error": "Failed to generate fix"},
                "file": file_path,
                "line": line_num,
            }
