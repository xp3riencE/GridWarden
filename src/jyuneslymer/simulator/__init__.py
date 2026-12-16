"""Synthetic traffic simulator: training data for the AI and a live attack demo."""

from __future__ import annotations

from .live import run_live_demo
from .scenarios import ATTACK_SCENARIOS, ScenarioContext
from .traffic import generate_dataset

__all__ = ["ATTACK_SCENARIOS", "ScenarioContext", "generate_dataset", "run_live_demo"]
