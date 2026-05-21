"""
Orchestrator — Coordinates all agents in the security audit pipeline.

The orchestrator is the brain of CodeGuard AI. It:
1. Receives audit requests
2. Invokes the Planner Agent to decompose tasks
3. Dispatches Scanner Agents in parallel
4. Collects findings and passes to Analyzer Agent
5. Sends analyzed findings to Fixer Agent
6. Triggers Reporter Agent for final output

This is where the heavy token consumption happens —
each stage makes multiple LLM calls with full context.
"""

import asyncio
import logging
import time
from typing import Dict, Any, List, Optional
from pathlib import Path

from .base import BaseAgent, AgentContext, TokenUsage
from .planner import PlannerAgent
from .analyzer import AnalyzerAgent
from .fixer import FixerAgent
from .reporter import ReporterAgent
from ..scanners.sast import SASTScanner
from ..scanners.dependency import DependencyScanner
from ..scanners.secret import SecretScanner
from ..scanners.pattern import PatternScanner

logger = logging.getLogger("codeguard.orchestrator")


class Orchestrator:
    """
    Multi-agent orchestrator for security audits.
    
    Manages the full pipeline from scan to report,
    coordinating 5+ specialized agents.
    """

    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.agent_config = config.get("agents", {}).get("orchestrator", {})
        self.max_parallel = self.agent_config.get("max_parallel", 4)
        self.timeout = self.agent_config.get("timeout", 600)
        
        # Initialize agents
        self.planner = PlannerAgent(config)
        self.analyzer = AnalyzerAgent(config)
        self.fixer = FixerAgent(config)
        self.reporter = ReporterAgent(config)
        
        # Initialize scanners
        self.scanners = [
            SASTScanner(config),
            DependencyScanner(config),
            SecretScanner(config),
            PatternScanner(config),
        ]

    async def run_audit(
        self,
        repo_path: str,
        deep: bool = True,
        compliance: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Run a complete security audit pipeline.
        
        Args:
            repo_path: Path to repository
            deep: Enable deep analysis (more tokens, better results)
            compliance: Compliance frameworks to check against
            
        Returns:
            Complete audit results with findings, analysis, fixes, and report
        """
        start_time = time.time()
        context = AgentContext(
            repo_path=repo_path,
            metadata={
                "deep_mode": deep,
                "compliance": compliance or ["owasp-top10", "cwe-top25"],
                "start_time": start_time,
            },
        )
        
        logger.info(f"🔍 Starting security audit for: {repo_path}")
        logger.info(f"   Deep mode: {deep} | Compliance: {compliance}")
        
        try:
            # Phase 1: Planning — Decompose the audit task
            logger.info("📋 Phase 1: Planning...")
            context = await self.planner.execute(context)
            
            # Phase 2: Scanning — Run all scanners in parallel
            logger.info("🔎 Phase 2: Scanning...")
            context = await self._run_scanners(context)
            
            # Phase 3: Analysis — Deep reasoning on findings
            logger.info("🧠 Phase 3: Analysis...")
            context = await self.analyzer.execute(context)
            
            if deep:
                # Phase 4: Fix Generation — Auto-generate patches
                logger.info("🔧 Phase 4: Fix Generation...")
                context = await self.fixer.execute(context)
            
            # Phase 5: Reporting — Generate final reports
            logger.info("📊 Phase 5: Reporting...")
            context = await self.reporter.execute(context)
            
            elapsed = time.time() - start_time
            token_report = context.token_usage.report()
            
            logger.info(f"✅ Audit complete in {elapsed:.1f}s")
            logger.info(f"   Findings: {len(context.findings)}")
            logger.info(f"   Token usage: {token_report['total_tokens']:,}")
            logger.info(f"   API calls: {token_report['api_calls']}")
            
            return {
                "repo_path": repo_path,
                "findings": context.findings,
                "analysis": context.analysis,
                "fixes": context.fixes,
                "report": context.metadata.get("report", {}),
                "token_usage": token_report,
                "elapsed_seconds": elapsed,
            }
            
        except Exception as e:
            logger.error(f"Audit failed: {e}", exc_info=True)
            raise
        finally:
            await self._cleanup()

    async def _run_scanners(self, context: AgentContext) -> AgentContext:
        """Run all scanner agents in parallel with concurrency control."""
        semaphore = asyncio.Semaphore(self.max_parallel)
        
        async def run_with_limit(scanner):
            async with semaphore:
                return await scanner.scan(context)
        
        results = await asyncio.gather(
            *[run_with_limit(s) for s in self.scanners],
            return_exceptions=True,
        )
        
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.error(f"Scanner {self.scanners[i].__class__.__name__} failed: {result}")
            elif result:
                context.findings.extend(result)
        
        logger.info(f"   Collected {len(context.findings)} raw findings from {len(self.scanners)} scanners")
        return context

    async def run_continuous(
        self,
        repo_path: str,
        interval: int = 3600,
        callback=None,
    ):
        """Run continuous monitoring — audit every `interval` seconds."""
        logger.info(f"🔄 Starting continuous monitoring: {repo_path} (every {interval}s)")
        
        while True:
            try:
                result = await self.run_audit(repo_path)
                if callback:
                    await callback(result)
            except Exception as e:
                logger.error(f"Monitoring cycle failed: {e}")
            
            await asyncio.sleep(interval)

    async def _cleanup(self):
        """Close all agent HTTP connections."""
        agents = [self.planner, self.analyzer, self.fixer, self.reporter] + self.scanners
        for agent in agents:
            try:
                await agent.close()
            except Exception:
                pass
