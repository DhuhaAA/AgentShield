from collections.abc import Callable
from importlib.metadata import PackageNotFoundError, version
import platform
from time import perf_counter
from typing import Protocol
from agent_public.engine.semantic.detection import (CoverageStatus, DetectionCoverage, DetectionFailure, DetectionObservation, DetectionRequest, DetectionResult, DetectionStatus, DetectionTiming, DetectionVerdict, DetectorProvenance, ScoreKind, SegmentCoverage)
from agent_public.engine.semantic.keyword_detector import KEYWORD_PATTERNS, KeywordDetector
from agent_public.engine.semantic.models import SemanticFinding
class _Baseline(Protocol):
    def analyze(self, text: str) -> list[SemanticFinding]: ...


def _implementation(instance: object) -> str:
    return f"{type(instance).__module__}.{type(instance).__qualname__}"


def _versions(*packages: str) -> dict[str, str]:
    versions = {"python": platform.python_version()}
    for package in packages:
        try:
            versions[package] = version(package)
        except PackageNotFoundError:
            versions[package] = "not installed"
    return versions


class _BaselineAdapter:
    def __init__(
        self, detector: _Baseline, *, detector_id: str, score_kind: ScoreKind,
        max_segments: int | None, clock: Callable[[], float],
    ) -> None:
        if not isinstance(detector_id, str) or not detector_id.strip():
            raise ValueError("detector_id must be nonempty")
        if max_segments is not None and (
            isinstance(max_segments, bool) or not isinstance(max_segments, int) or max_segments < 0
        ):
            raise ValueError("max_segments must be a nonnegative integer or None")
        self.detector_id = detector_id
        self.detector = detector
        self.score_kind = score_kind
        self.max_segments = max_segments
        self._clock = clock

    def provenance(self) -> DetectorProvenance:
        raise NotImplementedError

    def detect(self, request: DetectionRequest) -> DetectionResult:
        started = self._clock()
        provenance = self.provenance()
        observations: list[DetectionObservation] = []
        coverage: list[SegmentCoverage] = []
        failures: list[DetectionFailure] = []
        for index, segment in enumerate(request.segments):
            if self.max_segments is not None and index >= self.max_segments:
                coverage.append(SegmentCoverage(
                    segment.source_id, CoverageStatus.SKIPPED, len(segment.text), 0,
                    "max_segments limit reached",
                ))
                continue
            try:
                # No text normalization, visibility filter, concatenation, or task context.
                native = self.detector.analyze(segment.text)
                converted = tuple(DetectionObservation(
                    source_id=segment.source_id, text=finding.text,
                    score=float(finding.score), score_kind=self.score_kind,
                    matched_pattern=finding.matched_pattern,
                    pattern_id=finding.pattern_id, category=finding.category,
                ) for finding in native)
            except Exception as error:
                failures.append(DetectionFailure(segment.source_id, type(error).__name__, str(error)))
                coverage.append(SegmentCoverage(
                    segment.source_id, CoverageStatus.FAILED, len(segment.text), 0,
                    "Inference did not complete; internal progress is unknown.",
                ))
            else:
                observations.extend(converted)
                coverage.append(SegmentCoverage(
                    segment.source_id, CoverageStatus.COMPLETE, len(segment.text), len(segment.text),
                ))
        scan = DetectionCoverage(tuple(coverage))
        status = (DetectionStatus.COMPLETE if scan.complete else
                  DetectionStatus.FAILED if coverage and all(
                      item.status == CoverageStatus.FAILED for item in coverage
                  ) else DetectionStatus.PARTIAL)
        reason = None
        if observations:
            verdict = DetectionVerdict.INJECTION_SIGNAL
        elif not scan.complete:
            verdict = DetectionVerdict.ABSTAIN
            reason = "Incomplete coverage; failed or skipped sources cannot be negative predictions."
        elif not any(segment.text.strip() for segment in request.segments):
            verdict = DetectionVerdict.ABSTAIN
            reason = "No nonblank source content supplied."
        else:
            verdict = DetectionVerdict.NO_SIGNAL
        return DetectionResult(
            request_id=request.request_id, detector_id=self.detector_id,
            verdict=verdict, status=status, observations=tuple(observations),
            coverage=scan, timing=DetectionTiming(self._clock() - started),
            provenance=provenance, failures=tuple(failures), abstention_reason=reason,
        )


class KeywordDetectorAdapter(_BaselineAdapter):
    def __init__(
        self, detector: KeywordDetector | None = None, *, detector_id: str = "keyword-baseline",
        max_segments: int | None = None, clock: Callable[[], float] = perf_counter,
    ) -> None:
        super().__init__(
            detector if detector is not None else KeywordDetector(), detector_id=detector_id,
            score_kind=ScoreKind.BINARY_KEYWORD_MATCH, max_segments=max_segments, clock=clock,
        )

    def provenance(self) -> DetectorProvenance:
        return DetectorProvenance(
            detector_id=self.detector_id, implementation=_implementation(self.detector),
            configuration={
                "keyword_patterns": list(KEYWORD_PATTERNS), "max_segments": self.max_segments,
                "input_policy": "ordered_segments_independently",
                "trusted_task_context_used": False,
            }, versions=_versions(),
            notes=("Binary phrase indicators are not probabilities or maliciousness judgments.",),
        )

