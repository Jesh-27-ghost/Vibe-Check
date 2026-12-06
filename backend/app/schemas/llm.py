"""Pydantic schemas for provider-agnostic LLM configuration and GitHub intake."""

from typing import Literal, Optional
from pydantic import BaseModel, Field


LLMProvider = Literal["offline", "gemini", "openai", "ollama"]


class LLMConfig(BaseModel):
    """Session-scoped LLM configuration (never persisted to disk or scan store)."""

    provider: LLMProvider = Field(
        default="offline",
        description="LLM provider: offline, gemini, openai (or OpenAI-compatible), or ollama.",
    )
    model: Optional[str] = Field(
        default=None,
        max_length=128,
        description="Model identifier (e.g. gemini-2.5-flash, gpt-4o-mini, qwen2.5-coder).",
    )
    api_key: Optional[str] = Field(
        default=None,
        max_length=512,
        description="Optional API key kept strictly in request memory; never persisted or logged.",
    )
    base_url: Optional[str] = Field(
        default=None,
        max_length=256,
        description="Optional custom base URL for OpenAI-compatible or Ollama endpoints.",
    )


class LLMTestResponse(BaseModel):
    """Sanitized response from testing LLM connectivity."""

    ok: bool
    provider: str
    model: str
    mode: Literal["live", "offline"]
    message: str


class GitHubScanRequest(BaseModel):
    """Request payload for scanning a public HTTPS GitHub repository."""

    repo_url: str = Field(..., max_length=512, description="Public HTTPS GitHub repository URL.")
    branch: Optional[str] = Field(default=None, max_length=128, description="Optional branch or tag name.")
    llm_config: Optional[LLMConfig] = Field(
        default=None,
        description="Optional session-scoped LLM config for AI-assisted enrichment.",
    )
