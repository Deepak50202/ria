"""Loads config.yaml and the .env file into one settings dictionary.

Why: keeping settings and secrets out of the code means you can change a
model or threshold without editing Python, and your API key never ends up
on GitHub.
"""
import os
from pathlib import Path

import yaml
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent


def load_config(path: Path = PROJECT_ROOT / "config.yaml") -> dict:
    load_dotenv(PROJECT_ROOT / ".env")  # puts GEMINI_API_KEY into os.environ
    with open(path, encoding="utf-8") as f:
        config = yaml.safe_load(f)  # safe_load never runs code hidden in YAML
    config["gemini_api_key"] = os.environ.get("GEMINI_API_KEY", "")
    return config
