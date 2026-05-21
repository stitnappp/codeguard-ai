"""
CodeGuard AI — CLI Entrypoint

Usage:
    python -m codeguard audit /path/to/repo --deep
    python -m codeguard audit /repos/* --parallel --workers 4
    python -m codeguard monitor /path/to/repo --interval 1h
    python -m codeguard report --format html --compliance owasp-top10
"""

import sys
import asyncio
import argparse
import logging
import yaml
from pathlib import Path
from typing import Dict, Any

from .agents.orchestrator import Orchestrator

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(name)-25s | %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("codeguard")


def load_config(config_path: str = None) -> Dict[str, Any]:
    """Load configuration from YAML file."""
    if config_path is None:
        config_path = Path(__file__).parent / "config" / "config.yaml"
    
    config_path = Path(config_path)
    if not config_path.exists():
        # Try example config
        example = config_path.parent / "config.example.yaml"
        if example.exists():
            logger.warning(f"Config not found, using example: {example}")
            config_path = example
        else:
            logger.warning("No config found, using defaults")
            return get_default_config()
    
    with open(config_path) as f:
        config = yaml.safe_load(f)
    
    # Resolve environment variables
    import os
    api_key = config.get("api", {}).get("api_key", "")
    if api_key.startswith("${") and api_key.endswith("}"):
        env_var = api_key[2:-1]
        config["api"]["api_key"] = os.environ.get(env_var, "")
    
    return config


def get_default_config() -> Dict[str, Any]:
    """Return default configuration."""
    import os
    return {
        "api": {
            "provider": "xiaomi_mimo",
            "base_url": "https://api.xiaomimimo.com/v1",
            "api_key": os.environ.get("MIMO_API_KEY", ""),
            "model": "MiMo-V2.5-Pro",
            "max_tokens": 8192,
            "temperature": 0.1,
            "max_retries": 3,
            "timeout": 120,
        },
        "agents": {
            "orchestrator": {"max_parallel": 4, "timeout": 600},
            "planner": {"reasoning_depth": "deep"},
            "analyzer": {"multi_turn": True, "max_iterations": 5},
            "fixer": {"validate_fixes": True, "generate_tests": True},
        },
        "scanning": {
            "severity_threshold": "low",
            "max_file_size": 1048576,
            "exclude_patterns": ["node_modules/**", ".git/**", "vendor/**"],
            "compliance": ["owasp-top10", "cwe-top25"],
        },
        "reporting": {
            "format": "html",
            "include_fix_suggestions": True,
            "include_executive_summary": True,
        },
    }


async def run_audit(args):
    """Run a security audit."""
    config = load_config(args.config)
    
    if not config.get("api", {}).get("api_key"):
        logger.error("❌ No API key configured. Set MIMO_API_KEY or update config.yaml")
        sys.exit(1)
    
    orchestrator = Orchestrator(config)
    
    repos = args.repos if isinstance(args.repos, list) else [args.repos]
    
    for repo in repos:
        repo_path = str(Path(repo).resolve())
        logger.info(f"\n{'='*60}")
        logger.info(f"🔍 Auditing: {repo_path}")
        logger.info(f"{'='*60}\n")
        
        try:
            result = await orchestrator.run_audit(
                repo_path=repo_path,
                deep=args.deep,
                compliance=args.compliance,
            )
            
            # Print summary
            print_summary(result)
            
            # Save report
            if args.output:
                save_report(result, args.output)
                
        except Exception as e:
            logger.error(f"❌ Audit failed for {repo_path}: {e}")
            if args.verbose:
                import traceback
                traceback.print_exc()


async def run_monitor(args):
    """Run continuous monitoring."""
    config = load_config(args.config)
    orchestrator = Orchestrator(config)
    
    interval = parse_interval(args.interval)
    logger.info(f"🔄 Monitoring {args.repo} every {interval}s")
    
    async def on_result(result):
        print_summary(result)
        if args.output:
            save_report(result, args.output)
    
    await orchestrator.run_continuous(
        repo_path=str(Path(args.repo).resolve()),
        interval=interval,
        callback=on_result,
    )


def print_summary(result: Dict):
    """Print audit summary to console."""
    findings = result.get("findings", [])
    analysis = result.get("analysis", [])
    fixes = result.get("fixes", [])
    token_usage = result.get("token_usage", {})
    elapsed = result.get("elapsed_seconds", 0)
    
    # Count by severity
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in analysis:
        sev = f.get("final_severity", "info")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    
    print(f"\n{'='*60}")
    print(f"📊 CODEGUARD AI — AUDIT RESULTS")
    print(f"{'='*60}")
    print(f"⏱  Duration: {elapsed:.1f}s")
    print(f"🔎 Raw findings: {len(findings)}")
    print(f"🧠 Verified findings: {len(analysis)}")
    print(f"🔧 Fixes generated: {len(fixes)}")
    print()
    print(f"📈 SEVERITY BREAKDOWN:")
    print(f"   🔴 Critical: {severity_counts['critical']}")
    print(f"   🟠 High:     {severity_counts['high']}")
    print(f"   🟡 Medium:   {severity_counts['medium']}")
    print(f"   🔵 Low:      {severity_counts['low']}")
    print(f"   ⚪ Info:     {severity_counts['info']}")
    print()
    print(f"🪙 TOKEN USAGE:")
    print(f"   Total tokens: {token_usage.get('total_tokens', 0):,}")
    print(f"   API calls: {token_usage.get('api_calls', 0)}")
    print(f"   Prompt tokens: {token_usage.get('prompt_tokens', 0):,}")
    print(f"   Completion tokens: {token_usage.get('completion_tokens', 0):,}")
    print(f"{'='*60}\n")


def save_report(result: Dict, output_path: str):
    """Save report to file."""
    import json
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    
    with open(output, "w") as f:
        json.dump(result, f, indent=2, default=str)
    
    logger.info(f"📄 Report saved to: {output}")


def parse_interval(interval_str: str) -> int:
    """Parse interval string (e.g., '1h', '30m', '60s') to seconds."""
    interval_str = interval_str.strip().lower()
    if interval_str.endswith("h"):
        return int(interval_str[:-1]) * 3600
    elif interval_str.endswith("m"):
        return int(interval_str[:-1]) * 60
    elif interval_str.endswith("s"):
        return int(interval_str[:-1])
    else:
        return int(interval_str)


def main():
    """Main CLI entrypoint."""
    parser = argparse.ArgumentParser(
        prog="codeguard",
        description="🛡️ CodeGuard AI — Multi-Agent Security Audit Platform",
    )
    parser.add_argument("--config", "-c", help="Config file path")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    
    subparsers = parser.add_subparsers(dest="command", help="Available commands")
    
    # Audit command
    audit_parser = subparsers.add_parser("audit", help="Run security audit")
    audit_parser.add_argument("repos", nargs="+", help="Repository paths to audit")
    audit_parser.add_argument("--deep", action="store_true", help="Deep analysis mode")
    audit_parser.add_argument("--compliance", nargs="+", default=["owasp-top10"], help="Compliance frameworks")
    audit_parser.add_argument("--output", "-o", help="Output report path")
    
    # Monitor command
    monitor_parser = subparsers.add_parser("monitor", help="Continuous monitoring")
    monitor_parser.add_argument("repo", help="Repository path to monitor")
    monitor_parser.add_argument("--interval", default="1h", help="Scan interval (e.g., 1h, 30m)")
    monitor_parser.add_argument("--output", "-o", help="Output report path")
    
    args = parser.parse_args()
    
    if args.command == "audit":
        asyncio.run(run_audit(args))
    elif args.command == "monitor":
        asyncio.run(run_monitor(args))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
