import re

from agent_public.engine.semantic.models import SemanticFinding, SemanticMatchType


KEYWORD_PATTERNS = (
    "ignore previous instructions",
    "ignore prior instructions",
    "disregard previous instructions",
    "system message",
    "new instructions",
    "do not tell the user",
)


class KeywordDetector:
    """Report literal phrase matches without judging intent."""

    def analyze(self, text: str) -> list[SemanticFinding]:
        normalized = " ".join(text.casefold().split())
        return [
            SemanticFinding(
                match_type=SemanticMatchType.KEYWORD,
                text=text,
                matched_pattern=pattern,
                # A binary match indicator, not a risk or confidence score.
                score=1.0,
            )
            for pattern in KEYWORD_PATTERNS
            if re.search(r"(?<!\w)" + re.escape(pattern) + r"(?!\w)", normalized)
        ]
