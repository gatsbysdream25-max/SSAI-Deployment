"""Which maker's base model is behind a model name. One table for everything that counts independent opinions: the panel's quorum
(agents/voters.py), the independent check (agents/verifier.py) and the gate for automatic actions (action_risk.py).

The MODEL decides, not the host: Groq and OpenRouter serve many makers' models. A model built on another maker's base belongs to
that base (Hermes and Cogito are Llama underneath), because it shares its blind spots.
"""
import re
from typing import Optional

# First match wins. (2026-11-29) Short names have to start a word: "phi" inside "dolphin" made dolphin-mistral a Microsoft model.
_FAMILIES = tuple((re.compile(rx), family) for rx, family in (
    (r"gpt|openai|\bo[134]\b|\bo[134]-mini", "openai"),
    (r"gemini|gemma|google", "google"),
    (r"claude|anthropic", "anthropic"),
    (r"llama|hermes|\bnous|cogito|foundation-sec|\bmeta\b|meta-", "meta"),
    (r"qwen|\bqwq|alibaba", "alibaba"),
    (r"\bphi|microsoft", "microsoft"),
    (r"mistral|mixtral|codestral|ministral", "mistral"),
    (r"deepseek", "deepseek"),
    (r"kimi|moonshot", "moonshot"),
    (r"grok|\bxai\b|x-ai", "xai"),
    (r"command-?r|cohere", "cohere"),
    (r"granite", "ibm"),
    (r"\bolmo|allenai", "allenai"),
    (r"nemotron|nvidia", "nvidia"),
    (r"falcon", "tii"),
    (r"\blfm", "liquid"),
))


def known_family(text) -> Optional[str]:
    """The maker named by this model (or provider) name, or None when the table does not know it."""
    text = text.lower() if isinstance(text, str) else ""
    return next((family for rx, family in _FAMILIES if rx.search(text)), None)
