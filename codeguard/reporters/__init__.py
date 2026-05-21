"""
Reporters — Output formatters for audit results.
"""

import json
from typing import Dict, Any
from pathlib import Path
from datetime import datetime


def save_json_report(result: Dict, output_path: str):
    """Save audit results as JSON."""
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    
    with open(output, "w") as f:
        json.dump(result, f, indent=2, default=str)
    
    return str(output)


def save_html_report(result: Dict, output_path: str) -> str:
    """Generate and save HTML report."""
    report = result.get("report", {})
    exec_summary = report.get("executive_summary", {})
    tech_report = report.get("technical_report", {})
    compliance = report.get("compliance_report", {})
    token_usage = result.get("token_usage", {})
    
    # Count severities
    analysis = result.get("analysis", [])
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in analysis:
        sev = f.get("final_severity", "info")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CodeGuard AI — Security Audit Report</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0a0a0a; color: #e0e0e0; padding: 2rem; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        h1 {{ color: #00ff88; font-size: 2rem; margin-bottom: 0.5rem; }}
        h2 {{ color: #00cc66; font-size: 1.5rem; margin: 2rem 0 1rem; border-bottom: 1px solid #333; padding-bottom: 0.5rem; }}
        h3 {{ color: #88ffbb; font-size: 1.2rem; margin: 1rem 0 0.5rem; }}
        .subtitle {{ color: #888; margin-bottom: 2rem; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; margin: 1rem 0; }}
        .stat-card {{ background: #1a1a1a; border: 1px solid #333; border-radius: 8px; padding: 1.5rem; text-align: center; }}
        .stat-number {{ font-size: 2.5rem; font-weight: bold; }}
        .stat-label {{ color: #888; font-size: 0.9rem; margin-top: 0.5rem; }}
        .critical {{ color: #ff4444; }}
        .high {{ color: #ff8844; }}
        .medium {{ color: #ffaa44; }}
        .low {{ color: #44aaff; }}
        .info {{ color: #888; }}
        .finding {{ background: #1a1a1a; border: 1px solid #333; border-radius: 8px; padding: 1.5rem; margin: 1rem 0; }}
        .finding-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.5rem; }}
        .severity-badge {{ padding: 0.25rem 0.75rem; border-radius: 4px; font-size: 0.8rem; font-weight: bold; }}
        .severity-critical {{ background: #ff4444; color: white; }}
        .severity-high {{ background: #ff8844; color: white; }}
        .severity-medium {{ background: #ffaa44; color: black; }}
        .severity-low {{ background: #44aaff; color: white; }}
        code {{ background: #2a2a2a; padding: 0.2rem 0.4rem; border-radius: 3px; font-family: 'Fira Code', monospace; font-size: 0.9rem; }}
        pre {{ background: #2a2a2a; padding: 1rem; border-radius: 6px; overflow-x: auto; margin: 0.5rem 0; }}
        .token-stats {{ background: #1a1a2a; border: 1px solid #4444aa; border-radius: 8px; padding: 1.5rem; margin: 1rem 0; }}
        .footer {{ margin-top: 3rem; padding-top: 1rem; border-top: 1px solid #333; color: #666; text-align: center; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ CodeGuard AI</h1>
        <p class="subtitle">Security Audit Report — {datetime.now().strftime('%Y-%m-%d %H:%M')}</p>
        
        <h2>📊 Summary</h2>
        <div class="stats">
            <div class="stat-card">
                <div class="stat-number critical">{severity_counts['critical']}</div>
                <div class="stat-label">Critical</div>
            </div>
            <div class="stat-card">
                <div class="stat-number high">{severity_counts['high']}</div>
                <div class="stat-label">High</div>
            </div>
            <div class="stat-card">
                <div class="stat-number medium">{severity_counts['medium']}</div>
                <div class="stat-label">Medium</div>
            </div>
            <div class="stat-card">
                <div class="stat-number low">{severity_counts['low']}</div>
                <div class="stat-label">Low</div>
            </div>
        </div>
        
        <h2>🪙 Token Usage</h2>
        <div class="token-stats">
            <p><strong>Total Tokens:</strong> {token_usage.get('total_tokens', 0):,}</p>
            <p><strong>API Calls:</strong> {token_usage.get('api_calls', 0)}</p>
            <p><strong>Prompt Tokens:</strong> {token_usage.get('prompt_tokens', 0):,}</p>
            <p><strong>Completion Tokens:</strong> {token_usage.get('completion_tokens', 0):,}</p>
        </div>
        
        <h2>📋 Executive Summary</h2>
        <div class="finding">
            <p><strong>Risk Level:</strong> {exec_summary.get('risk_level', 'N/A')}</p>
            <p><strong>Business Impact:</strong> {exec_summary.get('business_impact', 'N/A')}</p>
            <h3>Key Findings</h3>
            <ul>
                {''.join(f'<li>{f}</li>' for f in exec_summary.get('key_findings', []))}
            </ul>
            <h3>Recommended Actions</h3>
            <ul>
                {''.join(f'<li>{a}</li>' for a in exec_summary.get('recommended_actions', []))}
            </ul>
        </div>
        
        <h2>🔍 Technical Findings</h2>
        {''.join(self._render_finding(f) for f in tech_report.get('findings_detail', [])[:20])}
        
        <div class="footer">
            <p>Generated by CodeGuard AI — Powered by Xiaomi MiMo V2.5</p>
            <p>Report ID: {result.get('repo_path', 'unknown')}</p>
        </div>
    </div>
</body>
</html>"""
    
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    
    with open(output, "w") as f:
        f.write(html)
    
    return str(output)


def _render_finding(finding: Dict) -> str:
    """Render a single finding as HTML."""
    severity = finding.get('severity', 'info')
    return f"""
    <div class="finding">
        <div class="finding-header">
            <h3>{finding.get('title', 'Unknown Finding')}</h3>
            <span class="severity-badge severity-{severity}">{severity.upper()}</span>
        </div>
        <p><strong>Location:</strong> <code>{finding.get('location', 'N/A')}</code></p>
        <p><strong>Description:</strong> {finding.get('description', 'N/A')}</p>
        <p><strong>Impact:</strong> {finding.get('impact', 'N/A')}</p>
        <p><strong>Recommendation:</strong> {finding.get('recommendation', 'N/A')}</p>
    </div>
    """
