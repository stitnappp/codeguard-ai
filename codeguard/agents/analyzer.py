"""
Analyzer Agent — Deep vulnerability analysis with multi-turn reasoning.

Takes raw scanner findings and:
1. Deduplicates across scanner sources
2. Classifies severity using chain-of-thought reasoning
3. Maps to compliance frameworks (OWASP, CWE, SOC2)
4. Assesses real-world exploitability vs theoretical risk
5. Prioritizes remediation order

This is the HEAVIEST token consumer — each finding gets
3-5 LLM calls for deep multi-turn analysis.
"""

import json
import logging
from typing import Dict, Any, List

from .base import BaseAgent, AgentContext

logger = logging.getLogger("codeguard.analyzer")


class AnalyzerAgent(BaseAgent):
    """Deep analysis of security findings with multi-turn reasoning."""

    SYSTEM_PROMPT = """You are the Analyzer Agent of CodeGuard AI.
Your job is to deeply analyze security findings and determine their true severity.

For each finding, you must:
1. Verify if it's a real vulnerability or false positive
2. Assess exploitability in the specific context
3. Determine the actual impact if exploited
4. Map to OWASP Top 10 and CWE categories
5. Recommend a priority for remediation

Think step by step. Consider the full context of the codebase.
A theoretical vulnerability in unused code is less urgent than
a practical vulnerability in active authentication flow.

Always respond with valid JSON."""

    async def execute(self, context: AgentContext) -> AgentContext:
        """Analyze all findings with deep reasoning."""
        findings = context.findings
        
        if not findings:
            logger.info("   No findings to analyze")
            context.analysis = []
            return context
        
        logger.info(f"   Analyzing {len(findings)} findings...")
        
        # Step 1: Deduplicate findings
        deduped = self._deduplicate_findings(findings)
        logger.info(f"   After dedup: {len(deduped)} unique findings")
        
        # Step 2: Batch findings for analysis (groups of 5)
        batches = [deduped[i:i+5] for i in range(0, len(deduped), 5)]
        all_analysis = []
        
        for batch_idx, batch in enumerate(batches):
            logger.info(f"   Analyzing batch {batch_idx + 1}/{len(batches)}...")
            
            # Multi-turn analysis for each batch
            analysis = await self._analyze_batch(batch, context)
            all_analysis.extend(analysis)
        
        # Step 3: Cross-reference and re-prioritize
        final_analysis = await self._cross_reference(all_analysis, context)
        
        context.analysis = final_analysis
        logger.info(f"   Analysis complete: {len(final_analysis)} verified findings")
        
        return context

    async def _analyze_batch(
        self, findings: List[Dict], context: AgentContext
    ) -> List[Dict]:
        """Analyze a batch of findings with multi-turn reasoning."""
        
        findings_text = json.dumps(findings, indent=2, default=str)
        
        # Turn 1: Initial assessment
        initial_prompt = f"""Analyze these security findings from a code audit:

{findings_text[:12000]}

For each finding, provide:
1. Is this a true positive, likely true positive, or likely false positive?
2. What is the real-world exploitability? (critical/high/medium/low/none)
3. What would be the impact if exploited?
4. What OWASP Top 10 category does this fall under?
5. What CWE ID applies?

Respond as JSON array:
[{{
    "finding_id": "original finding id or index",
    "verdict": "true_positive|likely_true_positive|likely_false_positive|false_positive",
    "exploitability": "critical|high|medium|low|none",
    "impact": "critical|high|medium|low|none",
    "owasp": "A01:2021 - Broken Access Control",
    "cwe": "CWE-79",
    "confidence": 0.0-1.0,
    "reasoning": "step by step reasoning"
}}]"""

        # Turn 2: Challenge the assessment (stress-test for false positives)
        follow_up_1 = """Now challenge your own assessment. For each finding:
1. Could this be a false positive? What context would make it safe?
2. Is the code actually reachable in production?
3. Are there existing mitigations (WAF, framework escaping, etc.)?
4. Re-assess the confidence score.

Update your analysis with these considerations. Return updated JSON."""

        # Turn 3: Final severity scoring
        follow_up_2 = """Based on your analysis and challenges, provide the final
severity assessment. For each finding give:
- final_severity: critical|high|medium|low|info
- remediation_priority: 1-N (1 = fix first)
- estimated_effort: hours to fix
- one_line_summary: plain English description

Return as JSON array."""

        # Execute multi-turn analysis
        responses = await self.call_llm_multi_turn(
            initial_prompt,
            [follow_up_1, follow_up_2],
            context,
        )
        
        # Parse the final response
        try:
            final = responses[-1].get("parsed", [])
            if isinstance(final, str):
                final = json.loads(final)
            return final if isinstance(final, list) else []
        except (json.JSONDecodeError, KeyError):
            logger.warning("Failed to parse analyzer response, using raw findings")
            return findings

    async def _cross_reference(
        self, analysis: List[Dict], context: AgentContext
    ) -> List[Dict]:
        """Cross-reference findings to identify patterns and re-prioritize."""
        if len(analysis) <= 1:
            return analysis
        
        analysis_text = json.dumps(analysis[:20], indent=2, default=str)
        
        prompt = f"""Review these analyzed security findings holistically:

{analysis_text[:8000]}

Identify:
1. Are there patterns? (e.g., multiple SQL injection points suggest systemic issue)
2. Which findings, if combined, create a higher severity attack chain?
3. Re-order by true business risk (not just CVSS score).
4. Group related findings into "security themes".

Return JSON:
{{
    "themes": [{{"name": "theme name", "finding_ids": [1,2,3], "combined_severity": "critical"}}],
    "attack_chains": [{{"description": "chain description", "steps": [1,2,3], "risk": "critical"}}],
    "final_priority_order": [3,1,2],
    "executive_summary": "2-3 sentence summary for non-technical stakeholders"
}}"""

        result = await self.call_llm(
            [{"role": "user", "content": prompt}],
            context,
            response_format={"type": "json_object"},
        )
        
        cross_ref = result.get("parsed", {})
        
        # Merge cross-reference data into analysis
        for item in analysis:
            item["cross_reference"] = cross_ref
        
        context.metadata["cross_reference"] = cross_ref
        
        return analysis

    def _deduplicate_findings(self, findings: List[Dict]) -> List[Dict]:
        """Remove duplicate findings based on file + line + type."""
        seen = set()
        deduped = []
        
        for finding in findings:
            key = (
                finding.get("file", ""),
                finding.get("line", 0),
                finding.get("type", ""),
                finding.get("rule_id", ""),
            )
            if key not in seen:
                seen.add(key)
                deduped.append(finding)
        
        return deduped
