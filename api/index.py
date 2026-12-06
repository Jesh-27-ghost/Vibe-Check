"""Vercel serverless entrypoint for VibeCheck FastAPI application."""

from backend.app.main import app

__all__ = ["app"]
