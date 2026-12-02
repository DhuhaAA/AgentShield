from dataclasses import dataclass
from enum import Enum


class SemanticMatchType(str, Enum):
    KEYWORD = "keyword"
    EMBEDDING = "embedding"


@dataclass
class SemanticFinding:
    match_type: SemanticMatchType

    text: str

    matched_pattern: str

    # Keyword: binary match indicator. Embedding: cosine similarity, not probability.
    score: float
    pattern_id: str | None = None
    category: str | None = None
