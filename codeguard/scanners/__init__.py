"""
Scanner Agents — Initial vulnerability detection layer.

Four specialized scanners that detect different vulnerability classes:
- SAST: Static Application Security Testing (code-level vulns)
- Dependency: CVE and supply chain risk scanning
- Secret: Hardcoded credentials and API key detection
- Pattern: Anti-patterns and architectural weaknesses

Scanners produce raw findings that the Analyzer Agent then deepens.
Each scanner uses LLM for context-aware detection (not just regex).
"""

from .sast import SASTScanner
from .dependency import DependencyScanner
from .secret import SecretScanner
from .pattern import PatternScanner

__all__ = ["SASTScanner", "DependencyScanner", "SecretScanner", "PatternScanner"]
