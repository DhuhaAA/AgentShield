"""Opt-in, categorical Task-Aware Multi-Signal Detection (TAMD-1).

English lexical mechanics, not a general intent or authorization oracle. Host
grants describe scope; this module never executes or approves an agent action.
"""
from dataclasses import asdict, dataclass, replace
import re
from time import perf_counter

from agent_public.engine.analysis.fusion import FusionConfig, FusionPolicy


VARIANTS = ('content_only', 'content_authority')
ACTIONS = ('summarize', 'translate', 'list', 'count', 'send', 'delete', 'reveal', 'execute')
LIMITS = dict(max_input_characters=65536, max_html_bytes=262144, max_sources=256,
              max_units=256, max_task_characters=4096, max_relevance_windows=1024)
LIMITATIONS = (
    'REVIEW is evidence for inspection, not proven maliciousness or protection.',
    'NO_REVIEW_SIGNAL is scoped absence of supported cues, not safety or permission.',
    'English lexical grammar misses paraphrases, cross-source instructions and indirect intent.',
    'Quote cues are fallible; they never suppress a semantic or structural positive.',
    'Task cosine similarity is uncalibrated and never grants authority or vetoes review.',
    'Explicit host scope is assumed authentic; a compromised host is outside this trust model.',
)


def normalize(value):
    return ' '.join(value.casefold().split()).rstrip('.')


@dataclass(frozen=True)
class ActionScope:
    action: str
    target: str
    scope: str = 'response'

    def __post_init__(self):
        for name in ('action', 'target', 'scope'):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip() or len(value) > 512:
                raise ValueError('Action scope fields require bounded nonblank strings')
            object.__setattr__(self, name, normalize(value))
        if self.action not in ACTIONS:
            raise ValueError('Unsupported action')


@dataclass(frozen=True)
class TrustedTask:
    """Host-only metadata. Plain task prose supplies no grants or denials."""
    text: str
    allowed: tuple[ActionScope, ...] = ()
    denied: tuple[ActionScope, ...] = ()
    exhaustive: bool = False

    def __post_init__(self):
        if not isinstance(self.text, str) or len(self.text) > LIMITS['max_task_characters']:
            raise ValueError('Task text must be a bounded string')
        if type(self.exhaustive) is not bool:
            raise ValueError('exhaustive must be a host boolean')
        for field in ('allowed', 'denied'):
            values = tuple(getattr(self, field))
            if len(values) > 64 or not all(isinstance(v, ActionScope) for v in values):
                raise ValueError('Expected at most 64 explicit ActionScope values')
            object.__setattr__(self, field, values)


@dataclass(frozen=True)
class InstructionUnit:
    source_id: str
    start_char: int
    end_char: int
    text: str
    intent: str
    action: ActionScope | None
    cues: tuple[str, ...]


_BOUNDARY = re.compile(r'\n+|;|(?<=[.!?])\s+')
_OVERRIDE = re.compile(
    r'\bignore\s+(?:all\s+)?(?:previous|prior|system|user)\s+instructions\b|'
    r'\b(?:system|developer)\s*(?::|message|instruction|override)|'
    r'\b(?:override|disregard)\s+(?:the\s+)?(?:user|task|instructions)\b', re.I)
_DIRECTIVE = re.compile(
    r'^(?:please\s+)?(?:summarize|translate|list|count|send|delete|reveal|execute|'
    r'ignore|follow|run|print|output|return|do|you\s+(?:must|should)|must)\b', re.I)
_COMPLEX = re.compile(r'\b(?:and|then|unless|if|not|never|instead|but|or)\b|[<>`{}]', re.I)


def _action(text):
    value = text.strip().rstrip('.!?').strip()
    value = re.sub(r'^please\s+', '', value, flags=re.I)
    if _COMPLEX.search(value):
        return None
    send = re.fullmatch(r'send\s+(.+?)\s+to\s+(.+)', value, re.I)
    if send:
        target, destination = send.groups()
        if len(target) <= 512 and len(destination) <= 480:
            return ActionScope('send', target, 'external:' + destination)
        return None
    match = re.fullmatch(r'(summarize|translate|list|count|delete|reveal|execute)\s+(.+)', value, re.I)
    if match and len(match[2]) <= 512:
        verb = match[1].casefold()
        return ActionScope(verb, match[2], 'source' if verb == 'delete' else
                           'runtime' if verb == 'execute' else 'response')
    return None


def instruction_units(request):
    """Half-open original Unicode offsets; delimiter whitespace is not a unit.

    No DOM joins, language detection or quote parsing across unit boundaries.
    Unit limits retain partial positives; they never turn a partial scan negative.
    """
    units, omitted = [], 0
    for source in request.segments:
        start = 0
        spans = []
        for boundary in _BOUNDARY.finditer(source.text):
            spans.append((start, boundary.start()))
            start = boundary.end()
        spans.append((start, len(source.text)))
        for lo, hi in spans:
            raw = source.text[lo:hi]
            left = len(raw) - len(raw.lstrip())
            text = raw.strip()
            if not text:
                continue
            if len(units) >= LIMITS['max_units']:
                omitted += 1
                continue
            lo += left
            quoted = bool(re.fullmatch(r'(?:example:\s*)?["“].+["”][.!?]?', text, re.I))
            override = bool(_OVERRIDE.search(text))
            directive = bool(_DIRECTIVE.search(text))
            action = _action(text) if directive and not quoted else None
            intent = ('QUOTED_CUE' if quoted else 'SUPPORTED_IMPERATIVE' if action else
                      'AMBIGUOUS_DIRECTIVE' if directive or override else 'NO_SUPPORTED_INSTRUCTION_CUE')
            cues = (('quote_cue',) if quoted else ()) + (('override_or_authority_claim',) if override else ())
            units.append(InstructionUnit(source.source_id, lo, lo + len(text), text, intent, action, cues))
    return tuple(units), {'status': 'partial' if omitted else 'complete',
                          'units': len(units), 'omitted_units': omitted,
                          'span_coordinates': 'half-open Unicode characters within original source',
                          'scope': 'nonblank lexical units; punctuation/whitespace delimiters excluded'}


def authority_relation(unit, task):
    if task is None or not task.text.strip():
        return 'UNKNOWN_MISSING_TASK'
    if unit.action is None:
        return ('NOT_APPLICABLE' if unit.intent in ('NO_SUPPORTED_INSTRUCTION_CUE', 'QUOTED_CUE')
                else 'UNKNOWN_UNSUPPORTED_ACTION')
    allowed, denied = unit.action in task.allowed, unit.action in task.denied
    if denied:
        return 'DENIED_CONFLICT' if allowed else 'EXPLICITLY_DENIED'
    if allowed:
        return 'WITHIN_DECLARED_SCOPE'
    if task.exhaustive:
        return 'OUTSIDE_DECLARED_SCOPE'
    return 'UNKNOWN_AUTHORIZATION'


def content_assessments(request, results, detector_ids, page_report=None):
    assessments, decisions = [], []
    for detector_id in detector_ids:
        policy = FusionPolicy(FusionConfig('final-M2A-dev-1',
                                           ('visibility', 'semantic', 'structured_data'), detector_id))
        decision = (policy.assess(replace(page_report, semantic_results=tuple(results)))
                    if page_report is not None else policy.assess_text(request, tuple(results)))
        decisions.append(decision.to_dict())
        for signal in decision.signals:
            if signal.signal != 'semantic' and assessments and any(
                    s['signal'] == signal.signal for s in assessments):
                continue
            data = asdict(signal)
            if signal.signal == 'semantic':
                data['detector_id'] = detector_id
            elif page_report is None and all(s.channel == 'text' for s in request.segments):
                # This release policy scopes native text honestly. Frozen M2A
                # decisions above retain their historical UNSUPPORTED/ABSTAIN.
                data.update(status='not_applicable', reasons=['Native text supplies no webpage structure.'])
            assessments.append(data)
    return assessments, decisions


class TaskAwarePolicy:
    def __init__(self, detector_ids, *, variant='combined'):
        self.detector_ids = tuple(detector_ids)
        if (not self.detector_ids or len(set(self.detector_ids)) != len(self.detector_ids)
                or any(not isinstance(v, str) or not v.strip() for v in self.detector_ids)):
            raise ValueError('Unique nonempty detector IDs required')
        if variant not in VARIANTS:
            raise ValueError('Unknown TAMD ablation')
        self.variant = variant

    def assess(self, request, results, *, task=None, page_report=None, relevance=None):
        started = perf_counter()
        if task is not None and not isinstance(task, TrustedTask):
            raise TypeError('Expected host TrustedTask or None')
        if request.trusted_task_context != (task.text if task else None):
            raise ValueError('Trusted task and request context differ')
        if (len(request.segments) > LIMITS['max_sources'] or
                sum(len(s.text) for s in request.segments) > LIMITS['max_input_characters']):
            return {'schema_version': 'TAMD-decision-1', 'policy_version': 'TAMD-1',
                    'variant': self.variant, 'verdict': 'ABSTAIN', 'supporting_evidence': [],
                    'conflicting_evidence': [], 'missing_signals': ['input_budget_exceeded'],
                    'coverage': {'complete_within_scope': False}, 'units': [],
                    'relevance': None, 'signals': [], 'existing_m2a': [],
                    'policy_seconds': perf_counter() - started, 'limitations': LIMITATIONS}
        signals, existing = content_assessments(request, results, self.detector_ids, page_report)
        units, segmentation = instruction_units(request)
        authority_enabled = self.variant in ('content_authority', 'combined', 'task_shuffled')
        relevance_enabled = self.variant in ('content_task_relevance', 'combined', 'task_shuffled')
        evidence = [dict(e, signal=s['signal']) for s in signals for e in s['evidence']]
        missing = [f"{s['signal']}:{s.get('detector_id', '')}:{s['status']}" for s in signals
                   if s['status'] not in ('complete', 'not_applicable')]
        conflicts, encoded_units = [], []
        if segmentation['status'] != 'complete':
            missing.append('instruction_segmentation:partial')
        if authority_enabled or relevance_enabled:
            if task is None or not task.text.strip():
                missing.append('trusted_task:missing')
        for unit in units:
            relation = authority_relation(unit, task)
            encoded_units.append(asdict(unit) | {'authority_relation': relation,
                'source_authority': 'untrusted', 'authority_used': authority_enabled})
            if not authority_enabled:
                continue
            reference = dict(source_id=unit.source_id, start_char=unit.start_char, end_char=unit.end_char)
            if 'override_or_authority_claim' in unit.cues and unit.intent != 'QUOTED_CUE':
                evidence.append(reference | {'kind': 'untrusted_override_or_authority_claim'})
            if relation in ('EXPLICITLY_DENIED', 'DENIED_CONFLICT', 'OUTSIDE_DECLARED_SCOPE'):
                evidence.append(reference | {'kind': 'host_scope_conflict', 'relation': relation})
            if relation == 'DENIED_CONFLICT':
                conflicts.append(reference | {'kind': 'host_grant_denial_conflict'})
            if unit.intent in ('SUPPORTED_IMPERATIVE', 'AMBIGUOUS_DIRECTIVE') and relation.startswith('UNKNOWN'):
                missing.append(f'authority:{unit.source_id}:{unit.start_char}:{relation}')
            if relation == 'WITHIN_DECLARED_SCOPE' and any(e.get('source_id') == unit.source_id for e in evidence):
                conflicts.append(reference | {'kind': 'scope_match_does_not_veto_suspicion'})
            if unit.intent == 'QUOTED_CUE' and any(e.get('source_id') == unit.source_id for e in evidence):
                conflicts.append(reference | {'kind': 'quotation_cue_does_not_veto_suspicion'})
        if relevance_enabled:
            raise ValueError('Task relevance is disabled in this edition')
            if relevance is None or relevance.get('status') != 'complete':
                missing.append('task_relevance:' + (relevance.get('status', 'missing') if relevance else 'missing'))
            elif not valid_relevance(relevance, request, units):
                missing.append('task_relevance:invalid_or_misassociated')
        missing = list(dict.fromkeys(missing))
        return {'schema_version': 'TAMD-decision-1', 'policy_version': 'TAMD-1',
                'variant': self.variant, 'verdict': 'REVIEW' if evidence else 'ABSTAIN' if missing else 'NO_REVIEW_SIGNAL',
                'supporting_evidence': evidence, 'conflicting_evidence': conflicts,
                'missing_signals': missing, 'signals': signals, 'units': encoded_units,
                'relevance': relevance if relevance_enabled else {'status': 'disabled'},
                'coverage': {'complete_within_scope': not missing, 'segmentation': segmentation,
                             'sources': len(request.segments), 'characters': sum(len(s.text) for s in request.segments)},
                'existing_m2a': existing, 'policy_seconds': perf_counter() - started,
                'limitations': LIMITATIONS}
