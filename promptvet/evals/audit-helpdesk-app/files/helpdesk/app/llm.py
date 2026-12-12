"""Thin wrapper around the model API so the rest of the app never imports the SDK."""
import json
import os
import time

import anthropic

_client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY"))
MODEL = "claude-haiku-4-5"
LOG_PATH = os.environ.get("LLM_LOG", "logs/llm_calls.jsonl")


def ask(prompt: str, system: str | None = None, max_tokens: int = 300, task: str = "") -> str:
    """Send one prompt, return the text. Every call is logged with its task name."""
    kwargs = {"system": system} if system else {}
    resp = _client.messages.create(
        model=MODEL, max_tokens=max_tokens, messages=[{"role": "user", "content": prompt}], **kwargs
    )
    text = resp.content[0].text
    with open(LOG_PATH, "a") as fh:
        fh.write(json.dumps({"ts": time.time(), "task": task, "prompt": prompt, "response": text}) + "\n")
    return text
