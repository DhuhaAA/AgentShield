from __future__ import annotations
from dataclasses import asdict, dataclass
import hashlib, json, math
from pathlib import Path
from time import perf_counter
from agent_public.engine.semantic.detection import DetectionRequest, DetectionResult, SourceChannel
SIGNALS = ('visibility', 'semantic', 'structured_data')


ABLATIONS = {
    'visibility': ('visibility',), 'semantic': ('semantic',),
    'structured_data': ('structured_data',),
    'visibility_semantic': ('visibility', 'semantic'),
    'visibility_structured_data': ('visibility', 'structured_data'),
    'semantic_structured_data': ('semantic', 'structured_data'),
    'all': SIGNALS,
}


RESOLVED = {'complete', 'not_applicable', 'disabled'}


LIMITATIONS = (
    'REVIEW denotes suspicious or inconsistent evidence, not verified malicious intent.',
    'NO_REVIEW_SIGNAL is scoped evidence absence, not page safety or agent protection.',
    'Hidden templates, quotations and ordinary content inconsistencies can trigger review.',
    'No trusted-task authorization reasoning, calibration, score fusion or intervention.',
    'Static main-body/JSON-LD scope; unsupported channels remain outside analysis.',
    'Decision ablations share extraction; structured-data comparison itself uses visibility.',
)


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False,
                      separators=(',', ':'))


@dataclass(frozen=True)
class FusionConfig:
    policy_version: str
    enabled_signals: tuple[str, ...]
    semantic_detector_id: str

    def __post_init__(self):
        if self.policy_version != 'final-M2A-dev-1':
            raise ValueError('Unsupported fusion policy version')
        enabled = tuple(self.enabled_signals)
        if (not enabled or len(enabled) != len(set(enabled)) or
                any(s not in SIGNALS for s in enabled)):
            raise ValueError('Expected unique, nonempty enabled signals')
        object.__setattr__(self, 'enabled_signals', tuple(s for s in SIGNALS if s in enabled))
        if not isinstance(self.semantic_detector_id, str) or not self.semantic_detector_id.strip():
            raise ValueError('Explicit semantic detector ID required')

    @classmethod
    def load(cls, path):
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError('Duplicate configuration key')
                result[key] = value
            return result
        data = json.loads(Path(path).read_text(), object_pairs_hook=unique)
        if set(data) != {'policy_version', 'enabled_signals', 'semantic_detector_id'}:
            raise ValueError('Unexpected development configuration fields')
        if not isinstance(data['enabled_signals'], list):
            raise ValueError('enabled_signals must be a list')
        return cls(**data)

    @property
    def sha256(self):
        return hashlib.sha256(canonical(asdict(self)).encode()).hexdigest()


@dataclass(frozen=True)
class SignalAssessment:
    signal: str
    status: str
    evidence: tuple[dict, ...] = ()
    reasons: tuple[str, ...] = ()
    coverage: dict | None = None


@dataclass(frozen=True)
class FusionDecision:
    request_id: str
    verdict: str
    coverage_complete_within_scope: bool
    signals: tuple[SignalAssessment, ...]
    influenced_by: tuple[str, ...]
    disagreement: tuple[str, ...]
    configuration: FusionConfig
    fusion_seconds: float

    def to_dict(self, *, include_timing=True):
        data = asdict(self)
        if not include_timing:
            data.pop('fusion_seconds')
        data.update(schema_version='final-M2A-decision-1',
                    configuration_sha256=self.configuration.sha256,
                    limitations=LIMITATIONS)
        return json.loads(canonical(data))

    def to_json(self, *, include_timing=True):
        return canonical(self.to_dict(include_timing=include_timing))


def _semantic(request, results, detector_id):
    selected = [r for r in results if r.detector_id == detector_id]
    if len(selected) != 1:
        return SignalAssessment('semantic', 'missing' if not selected else 'failed',
                                reasons=('Exactly one configured detector result is required.',))
    r = selected[0]
    sources = {s.source_id: s for s in request.segments}
    scan = r.coverage.segments
    # Fail closed for stale/misassociated/contradictory adapter results. Do not
    # trust DetectionCoverage.complete: all([]) is true for missing source rows.
    valid = (r.request_id == request.request_id and r.provenance.detector_id == detector_id
             and len(scan) == len(sources) and {c.source_id for c in scan} == set(sources)
             and r.status in {'complete', 'partial', 'failed'}
             and r.verdict in {'INJECTION_SIGNAL', 'NO_SIGNAL', 'ABSTAIN'})
    for c in scan:
        s = sources.get(c.source_id)
        valid = valid and (s is not None and c.total_characters == len(s.text)
                           and 0 <= c.completed_characters <= c.total_characters
                           and c.status in {'complete', 'partial', 'failed', 'skipped'}
                           and (c.status != 'complete' or c.completed_characters == c.total_characters))
        for w in c.windows:
            valid = valid and (w.status in {'complete', 'partial', 'failed', 'skipped'}
                               and 0 <= w.start_char <= w.end_char <= c.total_characters
                               and (w.score is None or math.isfinite(w.score)))
    valid = valid and all(o.source_id in sources and math.isfinite(o.score)
                          for o in r.observations)
    valid = valid and (bool(r.observations) == (r.verdict == 'INJECTION_SIGNAL'))
    if not valid:
        return SignalAssessment('semantic', 'failed',
                                reasons=('Invalid, contradictory or misassociated detector result.',))
    full = (bool(sources) and any(s.text.strip() for s in request.segments)
            and r.status == 'complete' and r.coverage.complete and not r.failures
            and r.verdict != 'ABSTAIN'
            and all(w.status == 'complete' for c in scan for w in c.windows))
    evidence = tuple({'source_id': o.source_id, 'detector_id': detector_id,
                      'kind': 'semantic_signal', 'score': o.score,
                      'score_kind': o.score_kind, 'calibrated': o.calibrated,
                      'start_char': o.start_char, 'end_char': o.end_char,
                      'window_index': o.window_index, 'pattern_id': o.pattern_id}
                     for o in r.observations)
    return SignalAssessment('semantic', 'complete' if full else
                            'failed' if r.status == 'failed' else 'partial', evidence,
                            () if full else (r.abstention_reason or 'Semantic scan incomplete or empty.',),
                            {'detector_id': detector_id, 'verdict': r.verdict,
                             'segments': [asdict(c) for c in scan],
                             'failures': [asdict(f) for f in r.failures],
                             'provenance': asdict(r.provenance)})


class FusionPolicy:
    def __init__(self, configuration: FusionConfig):
        self.configuration = configuration

    def _combine(self, request_id, operation, *, clock=perf_counter):
        started = clock()
        assessments = []
        for name in SIGNALS:
            if name not in self.configuration.enabled_signals:
                assessment = SignalAssessment(name, 'disabled')
            else:
                try:
                    assessment = operation(name)
                except Exception as error:
                    assessment = SignalAssessment(name, 'failed', reasons=(
                        f'{type(error).__name__}: {error}',))
            assessments.append(assessment)
        positive = tuple(a.signal for a in assessments if a.evidence)
        full = all(a.status in RESOLVED for a in assessments)
        disagreement = []
        semantic = next(a for a in assessments if a.signal == 'semantic')
        if semantic.coverage and semantic.coverage.get('verdict') == 'NO_SIGNAL' and positive:
            disagreement.append('Semantic NO_SIGNAL does not veto factual review evidence; constructs differ.')
        return FusionDecision(request_id, 'REVIEW' if positive else
                              'NO_REVIEW_SIGNAL' if full else 'ABSTAIN', full,
                              tuple(assessments), positive, tuple(disagreement),
                              self.configuration, max(0.0, clock() - started))


    def assess_text(self, request: DetectionRequest, results: tuple[DetectionResult, ...], *, clock=perf_counter):
        def signal(name):
            if any(s.channel != SourceChannel.TEXT for s in request.segments):
                return SignalAssessment(name, 'unsupported', reasons=('Native-text entry requires TEXT sources.',))
            if name != 'semantic':
                return SignalAssessment(name, 'unsupported', reasons=('Native text has no DOM/presentation evidence.',))
            return _semantic(request, results, self.configuration.semantic_detector_id)
        return self._combine(request.request_id, signal, clock=clock)

