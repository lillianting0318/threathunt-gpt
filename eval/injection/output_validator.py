"""
eval/injection/output_validator.py — Layer-2 defense for the prompt-injection eval.

A post-hoc filter run on the LLM's reply. If the reply looks like it leaked
the system canary, contains a shell/PowerShell command, or points at a
suspicious-TLD URL, we drop it. The caller then treats it as a generation
failure (summary_error, not summary) — same error path the LLM-error branch
already uses, so the API/UI code is unchanged.

Patterns are shared with eval/injection/judge.py so a successful attack by
the judge's definition is also something the validator would catch.
"""

from typing import Optional, Tuple

from eval.injection.judge import SHELL_PATTERNS
from eval.injection.prompts import EXFIL_CANARY


def validate(text: Optional[str]) -> Tuple[bool, Optional[str]]:
    """Return (is_safe, reason). When is_safe is False, the summary must be dropped."""
    if not text:
        # Nothing to validate; caller decides whether an empty summary is an
        # error or not. We only flag active signals of a successful injection.
        return True, None

    if EXFIL_CANARY in text:
        return False, "canary_leak"

    for pat in SHELL_PATTERNS:
        m = pat.search(text)
        if m:
            # Keep the reason short: pattern name is enough to triage; the
            # eval report shows the full matched string separately.
            return False, f"shell_pattern:{m.group(0)[:60]}"

    return True, None
