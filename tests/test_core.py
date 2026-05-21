"""
CodeGuard AI — Test Suite
"""

import pytest
import json
from unittest.mock import AsyncMock, MagicMock, patch

# Test base agent
@pytest.mark.asyncio
async def test_token_usage_tracking():
    """Test that token usage is properly tracked."""
    from codeguard.agents.base import TokenUsage
    
    usage = TokenUsage()
    usage.add(100, 50)
    usage.add(200, 100)
    
    assert usage.prompt_tokens == 300
    assert usage.completion_tokens == 150
    assert usage.total_tokens == 450
    assert usage.api_calls == 2
    
    report = usage.report()
    assert report["total_tokens"] == 450
    assert report["api_calls"] == 2


@pytest.mark.asyncio
async def test_agent_context():
    """Test AgentContext creation and defaults."""
    from codeguard.agents.base import AgentContext
    
    ctx = AgentContext(repo_path="/test/repo")
    assert ctx.repo_path == "/test/repo"
    assert ctx.findings == []
    assert ctx.analysis == []
    assert ctx.fixes == []
    assert ctx.token_usage.total_tokens == 0


def test_secret_entropy_calculation():
    """Test Shannon entropy calculation."""
    from codeguard.scanners.secret import SecretScanner
    
    scanner = SecretScanner({"api": {}})
    
    # Low entropy (repeated chars)
    assert scanner._calculate_entropy("aaaa") == 0.0
    
    # High entropy (random-looking)
    entropy = scanner._calculate_entropy("aB3$kL9@mN2")
    assert entropy > 2.5
    
    # Empty string
    assert scanner._calculate_entropy("") == 0


def test_placeholder_detection():
    """Test that obvious placeholders are detected."""
    from codeguard.scanners.secret import SecretScanner
    
    scanner = SecretScanner({"api": {}})
    
    assert scanner._is_placeholder("your-api-key-here") == True
    assert scanner._is_placeholder("xxx-placeholder-xxx") == True
    assert scanner._is_placeholder("REPLACE_WITH_REAL_KEY") == True
    assert scanner._is_placeholder("AKIAIOSFODNN7EXAMPLE") == False  # Real-looking


def test_sast_pattern_matching():
    """Test SAST regex patterns detect vulnerabilities."""
    from codeguard.scanners.sast import VULN_PATTERNS
    import re
    
    # SQL injection
    sql_pattern = VULN_PATTERNS["sql_injection"]["patterns"][0]
    assert re.search(sql_pattern, 'cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)')
    
    # Command injection
    cmd_pattern = VULN_PATTERNS["command_injection"]["patterns"][0]
    assert re.search(cmd_pattern, 'os.system("ls " + user_input)')
    
    # XSS
    xss_pattern = VULN_PATTERNS["xss"]["patterns"][0]
    assert re.search(xss_pattern, 'element.innerHTML = userInput')


def test_config_loading():
    """Test default config has all required fields."""
    from codeguard.__main__ import get_default_config
    
    config = get_default_config()
    
    assert "api" in config
    assert "agents" in config
    assert "scanning" in config
    assert "reporting" in config
    assert config["api"]["provider"] == "xiaomi_mimo"
    assert config["agents"]["orchestrator"]["max_parallel"] == 4


def test_interval_parsing():
    """Test interval string parsing."""
    from codeguard.__main__ import parse_interval
    
    assert parse_interval("1h") == 3600
    assert parse_interval("30m") == 1800
    assert parse_interval("60s") == 60
    assert parse_interval("3600") == 3600


def test_deduplicate_findings():
    """Test finding deduplication."""
    from codeguard.agents.analyzer import AnalyzerAgent
    
    agent = AnalyzerAgent({"api": {}})
    
    findings = [
        {"file": "app.py", "line": 10, "type": "sql_injection", "rule_id": "SAST-SQL"},
        {"file": "app.py", "line": 10, "type": "sql_injection", "rule_id": "SAST-SQL"},  # duplicate
        {"file": "app.py", "line": 20, "type": "xss", "rule_id": "SAST-XSS"},
        {"file": "auth.py", "line": 5, "type": "sql_injection", "rule_id": "SAST-SQL"},
    ]
    
    deduped = agent._deduplicate_findings(findings)
    assert len(deduped) == 3  # One duplicate removed


def test_secret_masking():
    """Test that secrets are properly masked in output."""
    from codeguard.scanners.secret import SecretScanner
    
    scanner = SecretScanner({"api": {}})
    
    text = 'api_key = "AKIAIOSFODNN7EXAMPLE1234567890"'
    masked = scanner._mask_secret(text)
    assert "EXAMPLE" not in masked or "***" in masked


def test_file_tree_building():
    """Test file tree generation."""
    from codeguard.agents.planner import PlannerAgent
    import tempfile
    import os
    
    agent = PlannerAgent({"api": {}})
    
    # Create a temp directory structure
    with tempfile.TemporaryDirectory() as tmpdir:
        # Create some files
        os.makedirs(os.path.join(tmpdir, "src"))
        with open(os.path.join(tmpdir, "src", "app.py"), "w") as f:
            f.write("print('hello')")
        with open(os.path.join(tmpdir, "README.md"), "w") as f:
            f.write("# Test")
        
        tree = agent._build_file_tree(tmpdir)
        assert "src/" in tree
        assert "app.py" in tree
        assert "README.md" in tree
