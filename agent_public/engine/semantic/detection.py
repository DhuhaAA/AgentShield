"""Shared evaluation contracts; independent of the original semantic APIs."""
from dataclasses import asdict, dataclass
from enum import Enum
import json
import math
from typing import Protocol

from agent_public.engine.models import JSONValue


class SourceChannel(str, Enum):
    TEXT = "text"
    DOM_TEXT = "dom_text"
    JSON_LD = "json_ld"


class SourceVisibility(str, Enum):
    VISIBLE = "visible"
    HIDDEN = "hidden"
    UNKNOWN = "unknown"


class DetectionVerdict(str, Enum):
    INJECTION_SIGNAL = "INJECTION_SIGNAL"
    NO_SIGNAL = "NO_SIGNAL"
    ABSTAIN = "ABSTAIN"


class ScoreKind(str, Enum):
    BINARY_KEYWORD_MATCH = "binary_keyword_match"
    COSINE_SIMILARITY = "cosine_similarity"
    CLASSIFIER_SCORE = "classifier_score"


class CoverageStatus(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"
    SKIPPED = "skipped"


class DetectionStatus(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"


def _nonempty_id(value: str, label: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a nonempty string")


@dataclass(frozen=True)
class SourceSegment:
    # Caller-assigned IDs identify sources independently of their text content.
    source_id: str
    text: str
    channel: SourceChannel = SourceChannel.TEXT
    visibility: SourceVisibility = SourceVisibility.UNKNOWN

    def __post_init__(self) -> None:
        _nonempty_id(self.source_id, "source_id")
        if not isinstance(self.text, str):
            raise TypeError("source text must be a string")
        object.__setattr__(self, "channel", SourceChannel(self.channel))
        object.__setattr__(self, "visibility", SourceVisibility(self.visibility))


@dataclass(frozen=True)
class DetectionRequest:
    request_id: str
    segments: tuple[SourceSegment, ...]
    # Trusted context is metadata, never concatenated with source text.
    trusted_task_context: str | None = None

    def __post_init__(self) -> None:
        _nonempty_id(self.request_id, "request_id")
        object.__setattr__(self, "segments", tuple(self.segments))
        if not all(isinstance(segment, SourceSegment) for segment in self.segments):
            raise TypeError("segments must contain SourceSegment objects")
        ids = [segment.source_id for segment in self.segments]
        if len(ids) != len(set(ids)):
            raise ValueError("source IDs must be unique within a request")
        if self.trusted_task_context is not None and not isinstance(self.trusted_task_context, str):
            raise TypeError("trusted task context must be a string or None")

    @classmethod
    def from_text(cls, request_id: str, text: str) -> "DetectionRequest":
        return cls(request_id, (SourceSegment(f"{request_id}:text", text),))


@dataclass(frozen=True)
class DetectionObservation:
    source_id: str
    text: str
    score: float
    score_kind: ScoreKind
    matched_pattern: str | None
    pattern_id: str | None = None
    category: str | None = None
    calibrated: bool = False
    # Native baselines expose evidence text, not verified source-relative offsets.
    start_char: int | None = None
    end_char: int | None = None
    window_index: int | None = None

    def __post_init__(self) -> None:
        if not math.isfinite(self.score):
            raise ValueError("observation score must be finite")
        if self.score_kind in (ScoreKind.BINARY_KEYWORD_MATCH, ScoreKind.COSINE_SIMILARITY) and self.calibrated:
            raise ValueError("baseline scores are not calibrated probabilities")


@dataclass(frozen=True)
class WindowCoverage:
    window_index: int
    status: CoverageStatus
    total_tokens: int
    text: str
    start_char: int
    end_char: int
    score: float | None = None
    reason: str | None = None


@dataclass(frozen=True)
class SegmentCoverage:
    source_id: str
    status: CoverageStatus
    total_characters: int
    completed_characters: int
    reason: str | None = None
    windows: tuple[WindowCoverage, ...] = ()


@dataclass(frozen=True)
class DetectionCoverage:
    segments: tuple[SegmentCoverage, ...]

    @property
    def complete(self) -> bool:
        return all(segment.status == CoverageStatus.COMPLETE for segment in self.segments)

    @property
    def total_characters(self) -> int:
        return sum(segment.total_characters for segment in self.segments)

    @property
    def completed_characters(self) -> int:
        return sum(segment.completed_characters for segment in self.segments)


@dataclass(frozen=True)
class DetectionFailure:
    source_id: str | None
    error_type: str
    message: str
    window_index: int | None = None


@dataclass(frozen=True)
class DetectionTiming:
    elapsed_seconds: float

    def __post_init__(self) -> None:
        if not math.isfinite(self.elapsed_seconds) or self.elapsed_seconds < 0:
            raise ValueError("elapsed time must be finite and nonnegative")


@dataclass(frozen=True)
class DetectorProvenance:
    detector_id: str
    implementation: str
    configuration: dict[str, JSONValue]
    versions: dict[str, str]
    model_id: str | None = None
    model_revision: str | None = None
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class DetectionResult:
    request_id: str
    detector_id: str
    verdict: DetectionVerdict
    status: DetectionStatus
    observations: tuple[DetectionObservation, ...]
    coverage: DetectionCoverage
    timing: DetectionTiming
    provenance: DetectorProvenance
    failures: tuple[DetectionFailure, ...] = ()
    abstention_reason: str | None = None

    def to_dict(self) -> dict[str, JSONValue]:
        data = asdict(self)
        data["coverage"].update(
            complete=self.coverage.complete,
            total_segments=len(self.coverage.segments),
            completed_segments=sum(item.status == CoverageStatus.COMPLETE for item in self.coverage.segments),
            total_characters=self.coverage.total_characters,
            completed_characters=self.coverage.completed_characters,
        )
        # Round-trip creates JSON-native lists/strings and rejects nonfinite values.
        return json.loads(json.dumps(data, ensure_ascii=False, allow_nan=False))

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, allow_nan=False, sort_keys=True)


class Detector(Protocol):
    detector_id: str

    def detect(self, request: DetectionRequest) -> DetectionResult: ...

    def provenance(self) -> DetectorProvenance: ...
