"""Thin native boundary to the exported original keyword/TAMD definitions."""
import hashlib
from agent_public.engine.analysis.tamd import ActionScope,TrustedTask,TaskAwarePolicy
from agent_public.engine.semantic.detection import DetectionRequest,SourceSegment
from agent_public.engine.semantic.adapters import KeywordDetectorAdapter

def validate(data):
    if not isinstance(data,dict) or set(data)!={'kind','source','detector','variant','task'}:raise ValueError('schema')
    if data['kind']!='text' or data['detector']!='keyword' or data['variant'] not in ('content_only','content_authority'):raise ValueError('capability')
    if not isinstance(data['source'],str) or len(data['source'].encode('utf-8'))>16384:raise ValueError('source')
    task=data['task']
    if task is not None:
        if not isinstance(task,dict) or set(task)!={'text','allowed','denied','exhaustive'}:raise ValueError('task')
        if not isinstance(task['text'],str) or len(task['text'].encode('utf-8'))>2048 or type(task['exhaustive']) is not bool:raise ValueError('task')
        for key in ('allowed','denied'):
            if not isinstance(task[key],list) or len(task[key])>8:raise ValueError('scope')
            for scope in task[key]:
                if not isinstance(scope,dict) or set(scope)!={'action','target','scope'}:raise ValueError('scope')
                if any(not isinstance(v,str) or not v.strip() or len(v)>256 for v in scope.values()):raise ValueError('scope')
                ActionScope(**scope)
    return data

def analyze(data):
    validate(data);raw=data['task']
    task=None if raw is None else TrustedTask(raw['text'],tuple(ActionScope(**s) for s in raw['allowed']),tuple(ActionScope(**s) for s in raw['denied']),raw['exhaustive'])
    request=DetectionRequest('analysis',(SourceSegment('input:text',data['source']),),trusted_task_context=task.text if task else None)
    result=KeywordDetectorAdapter().detect(request)
    decision=TaskAwarePolicy(('keyword-baseline',),variant=data['variant']).assess(request,(result,),task=task)
    return {'schema_version':'AgentShield-public-1','edition':'Native keyword/TAMD demonstration','source':{'id':'input:text','text':data['source'],'sha256':hashlib.sha256(data['source'].encode()).hexdigest(),'coordinates':'half-open Unicode characters'},'task':raw,'detector':'keyword','decision':decision,'detector_result':result.to_dict(),'limitations':['Visitor task/scope is demonstration input, not authenticated permission.','No HTML structure, learned inference, agent execution or protection guarantee.','JSON export contains supplied text/task/scope.']}
