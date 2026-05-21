"""
Base Agent — Foundation for all CodeGuard AI agents.

Every agent inherits from this base class which provides:
- MiMo API integration with retry logic
- Token usage tracking
- Structured prompting with system context
- Error handling and logging
"""

import json
import time
import logging
import asyncio
from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field
from abc import ABC, abstractmethod

import httpx

logger = logging.getLogger("codeguard.agents")


@dataclass
class TokenUsage:
    """Track token consumption across agents."""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    api_calls: int = 0

    def add(self, prompt: int, completion: int):
        self.prompt_tokens += prompt
        self.completion_tokens += completion
        self.total_tokens += prompt + completion
        self.api_calls += 1

    def report(self) -> Dict[str, int]:
        return {
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "api_calls": self.api_calls,
        }


@dataclass
class AgentContext:
    """Shared context passed between agents in the pipeline."""
    repo_path: str
    findings: List[Dict] = field(default_factory=list)
    analysis: List[Dict] = field(default_factory=list)
    fixes: List[Dict] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    token_usage: TokenUsage = field(default_factory=TokenUsage)


class BaseAgent(ABC):
    """
    Base class for all CodeGuard AI agents.
    
    Provides MiMo API integration, structured prompting,
    and token tracking. Each subclass implements specific
    analysis logic.
    """

    SYSTEM_PROMPT = """You are CodeGuard AI, a specialized security analysis agent.
You provide precise, actionable security findings.
Always respond in structured JSON format when requested.
Be thorough — false negatives are worse than false positives."""

    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.api_config = config.get("api", {})
        self.base_url = self.api_config.get("base_url", "https://api.xiaomimimo.com/v1")
        self.api_key = self.api_config.get("api_key", "")
        self.model = self.api_config.get("model", "MiMo-V2.5-Pro")
        self.max_tokens = self.api_config.get("max_tokens", 8192)
        self.temperature = self.api_config.get("temperature", 0.1)
        self.max_retries = self.api_config.get("max_retries", 3)
        self.timeout = self.api_config.get("timeout", 120)
        self._client: Optional[httpx.AsyncClient] = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                base_url=self.base_url,
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                },
                timeout=httpx.Timeout(self.timeout),
            )
        return self._client

    async def call_llm(
        self,
        messages: List[Dict[str, str]],
        context: AgentContext,
        response_format: Optional[Dict] = None,
        temperature: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Call MiMo API with retry logic and token tracking.
        
        Args:
            messages: Conversation messages
            context: Shared agent context (for token tracking)
            response_format: Optional JSON mode
            temperature: Override default temperature
            
        Returns:
            API response dict with parsed content
        """
        client = await self._get_client()
        
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": self.SYSTEM_PROMPT},
                *messages,
            ],
            "max_tokens": self.max_tokens,
            "temperature": temperature or self.temperature,
        }
        
        if response_format:
            payload["response_format"] = response_format

        for attempt in range(self.max_retries):
            try:
                start = time.time()
                response = await client.post("/chat/completions", json=payload)
                elapsed = time.time() - start
                
                if response.status_code == 429:
                    wait = min(2 ** attempt * 2, 30)
                    logger.warning(f"Rate limited, waiting {wait}s (attempt {attempt + 1})")
                    await asyncio.sleep(wait)
                    continue
                    
                response.raise_for_status()
                data = response.json()
                
                # Track token usage
                usage = data.get("usage", {})
                context.token_usage.add(
                    usage.get("prompt_tokens", 0),
                    usage.get("completion_tokens", 0),
                )
                
                logger.info(
                    f"LLM call completed in {elapsed:.1f}s | "
                    f"tokens: {usage.get('total_tokens', '?')} | "
                    f"model: {self.model}"
                )
                
                content = data["choices"][0]["message"]["content"]
                
                # Try to parse JSON if expected
                parsed = content
                if response_format and response_format.get("type") == "json_object":
                    try:
                        parsed = json.loads(content)
                    except json.JSONDecodeError:
                        logger.warning("Failed to parse JSON response, returning raw text")
                
                return {
                    "content": content,
                    "parsed": parsed,
                    "usage": usage,
                    "elapsed": elapsed,
                }
                
            except httpx.HTTPStatusError as e:
                logger.error(f"API error (attempt {attempt + 1}): {e.response.status_code}")
                if attempt == self.max_retries - 1:
                    raise
                await asyncio.sleep(2 ** attempt)
            except httpx.RequestError as e:
                logger.error(f"Request error (attempt {attempt + 1}): {e}")
                if attempt == self.max_retries - 1:
                    raise
                await asyncio.sleep(2 ** attempt)

        raise RuntimeError(f"Failed after {self.max_retries} attempts")

    async def call_llm_multi_turn(
        self,
        initial_prompt: str,
        follow_ups: List[str],
        context: AgentContext,
        system_override: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Multi-turn conversation with the LLM.
        Used for deep reasoning chains that require iterative refinement.
        Each turn consumes tokens — this is where heavy usage comes from.
        """
        messages = [{"role": "user", "content": initial_prompt}]
        responses = []
        
        system = system_override or self.SYSTEM_PROMPT
        
        for i, follow_up in enumerate(follow_ups):
            # Call LLM with accumulated conversation
            result = await self.call_llm(messages, context)
            responses.append(result)
            
            # Add assistant response to conversation
            messages.append({"role": "assistant", "content": result["content"]})
            # Add follow-up question
            messages.append({"role": "user", "content": follow_up})
            
            logger.debug(f"Multi-turn step {i + 1}/{len(follow_ups)} completed")
        
        # Final call
        result = await self.call_llm(messages, context)
        responses.append(result)
        
        return responses

    @abstractmethod
    async def execute(self, context: AgentContext) -> AgentContext:
        """Execute the agent's primary task. Must be implemented by subclasses."""
        pass

    async def close(self):
        if self._client and not self._client.is_closed:
            await self._client.aclose()
