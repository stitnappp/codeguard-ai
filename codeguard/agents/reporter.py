"""
Reporter Agent — Synthesizes findings into structured reports.

Generates multiple report formats:
- Executive Summary (for leadership)
- Technical Deep-Dive (for engineers)
- Compliance Matrix (for auditors)
- Trend Analysis (for security teams)

Token-heavy: synthesizes all findings + analysis into coherent narratives.
"""

import json
import logging
from typing import Dict, Any, List
from datetime import datetime

from .base import BaseAgent, AgentContext

logger = logging.getLogger("codeguard.reporter")


class ReporterAgent(BaseAgent):
    """Generates comprehensive security audit reports."""

    SYSTEM_PROMPT = """You are the Reporter Agent of CodeGuard AI.
Your job is to synthesize security audit results into clear, actionable reports.

You produce three types of reports:
1. Executive Summary — non-technical, business impact focused
2. Technical Report — detailed findings with code references
3. Compliance Report — mapping to security frameworks

Use clear, professional language. Prioritize by business impact.
Always respond with valid JSON."""

    async def execute(self, context: AgentContext) -> AgentContext:
        """Generate all report types."""
        logger.info("   Generating reports...")
        
        analysis = context.analysis
        fixes = context.fixes
        cross_ref = context.metadata.get("cross_reference", {})
        
        # Generate executive summary
        exec_summary = await self._generate_executive_summary(
            analysis, fixes, cross_ref, context
        )
        
        # Generate technical report
        tech_report = await self._generate_technical_report(
            analysis, fixes, context
        )
        
        # Generate compliance report
        compliance_report = await self._generate_compliance_report(
            analysis, context
        )
        
        context.metadata["report"] = {
            "executive_summary": exec_summary,
            "technical_report": tech_report,
            "compliance_report": compliance_report,
            "generated_at": datetime.utcnow().isoformat(),
            "repo_path": context.repo_path,
            "total_findings": len(analysis),
            "total_fixes": len(fixes),
            "token_usage": context.token_usage.report(),
        }
        
        return context

    async def _generate_executive_summary(
        self, analysis, fixes, cross_ref, context
    ) -> Dict:
        """Generate executive summary for non-technical stakeholders."""
        
        stats = self._compute_stats(analysis)
        
        prompt = f"""Generate an executive summary for a security audit:

## Audit Statistics
- Total findings: {stats['total']}
- Critical: {stats['critical']}
- High: {stats['high']}
- Medium: {stats['medium']}
- Low: {stats['low']}
- Verified true positives: {stats['true_positives']}
- Fixes generated: {len(fixes)}

## Security Themes
{json.dumps(cross_ref.get('themes', [])[:5], indent=2, default=str)[:3000]}

## Attack Chains Identified
{json.dumps(cross_ref.get('attack_chains', [])[:3], indent=2, default=str)[:2000]}

Create an executive summary as JSON:
{{
    "title": "Security Audit Executive Summary",
    "risk_level": "critical|high|medium|low",
    "key_findings": ["3-5 bullet points for leadership"],
    "business_impact": "paragraph on business risk",
    "recommended_actions": ["top 3-5 prioritized actions"],
    "estimated_remediation_effort": "total hours/days",
    "positive_findings": ["what's done well"],
    "next_steps": "what to do next"
}}"""

        result = await self.call_llm(
            [{"role": "user", "content": prompt}],
            context,
            response_format={"type": "json_object"},
        )
        return result.get("parsed", {})

    async def _generate_technical_report(
        self, analysis, fixes, context
    ) -> Dict:
        """Generate detailed technical report for engineers."""
        
        findings_sample = json.dumps(analysis[:10], indent=2, default=str)[:8000]
        fixes_sample = json.dumps(fixes[:5], indent=2, default=str)[:4000]
        
        prompt = f"""Generate a technical security report:

## Findings (top 10 of {len(analysis)})
{findings_sample}

## Fixes Generated (top 5 of {len(fixes)})
{fixes_sample}

Create a technical report as JSON:
{{
    "title": "Technical Security Audit Report",
    "methodology": "description of the multi-agent analysis approach",
    "findings_detail": [
        {{
            "id": "finding id",
            "title": "short title",
            "severity": "critical|high|medium|low",
            "location": "file:line",
            "description": "detailed technical description",
            "impact": "what could happen",
            "recommendation": "how to fix",
            "code_reference": "the vulnerable code snippet"
        }}
    ],
    "remediation_plan": [
        {{"priority": 1, "finding": "title", "effort": "hours", "approach": "how to fix"}}
    ],
    "architecture_recommendations": ["structural improvements"],
    "testing_recommendations": ["security testing suggestions"]
}}"""

        result = await self.call_llm(
            [{"role": "user", "content": prompt}],
            context,
            response_format={"type": "json_object"},
        )
        return result.get("parsed", {})

    async def _generate_compliance_report(
        self, analysis, context
    ) -> Dict:
        """Generate compliance mapping report."""
        compliance = context.metadata.get("compliance", ["owasp-top10", "cwe-top25"])
        
        # Build OWASP mapping
        owasp_mapping = {}
        for finding in analysis:
            owasp = finding.get("owasp", "Unknown")
            if owasp not in owasp_mapping:
                owasp_mapping[owasp] = []
            owasp_mapping[owasp].append(finding)
        
        mapping_text = json.dumps(
            {k: len(v) for k, v in owasp_mapping.items()},
            indent=2,
        )
        
        prompt = f"""Generate a compliance report based on audit findings:

## Compliance Frameworks Requested: {', '.join(compliance)}

## OWASP Top 10 Mapping
{mapping_text}

## Total Findings by Severity
{json.dumps(self._compute_stats(analysis), indent=2)}

Create a compliance report as JSON:
{{
    "frameworks_checked": {json.dumps(compliance)},
    "owasp_top_10": {{
        "A01:2021": {{"status": "pass|fail|warning", "findings_count": 0, "details": "..."}},
        "A02:2021": {{"status": "pass|fail|warning", "findings_count": 0, "details": "..."}},
        ...
    }},
    "compliance_score": "percentage score",
    "critical_gaps": ["list of compliance gaps"],
    "recommendations": ["compliance improvement recommendations"]
}}"""

        result = await self.call_llm(
            [{"role": "user", "content": prompt}],
            context,
            response_format={"type": "json_object"},
        )
        return result.get("parsed", {})

    def _compute_stats(self, analysis: List[Dict]) -> Dict[str, int]:
        """Compute finding statistics."""
        stats = {
            "total": len(analysis),
            "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
            "true_positives": 0,
        }
        for f in analysis:
            sev = f.get("final_severity", "info")
            if sev in stats:
                stats[sev] += 1
            if f.get("verdict") in ("true_positive", "likely_true_positive"):
                stats["true_positives"] += 1
        return stats
