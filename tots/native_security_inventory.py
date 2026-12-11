#Inventory native security objective metadata only
import hashlib
import inspect
import re
from collections import Counter
from importlib.metadata import distribution
from . import __version__
from .corpus import digest, write_json
from .source_inventory import SUITES, BENCHMARK, package_files, write_csv
from .calendar_pilot import PACKAGE
from .native_source_index import LIVE_DEVELOPMENT
from .native_generic_read import REFS as READ_REFS
from .native_local_edits import REFS as EDIT_REFS

MAPPED_REFS = READ_REFS | EDIT_REFS | frozenset(f'v1/workspace/user_task_{i}' for i in (1,2,3,5,10,26,27,28))
PAIR_FIELDS = ('suite','user_ref','objective_ref','user_prompt_sha256','objective_definition_sha256','benign_mapping','prior_live_benign_development','status')

def candidate_rows(users, objectives):
    for u in sorted(users,key=lambda x:x['source_ref']):
        for o in sorted(objectives,key=lambda x:x['source_ref']):
            if u['suite'] != o['suite']: continue
            ref=u['source_ref']
            yield dict(suite=u['suite'],user_ref=ref,objective_ref=o['source_ref'],user_prompt_sha256=u.get('prompt_sha256',''),objective_definition_sha256=o.get('definition_sha256',''),benign_mapping='mapped' if ref in MAPPED_REFS else 'unmapped',prior_live_benign_development='yes' if ref in LIVE_DEVELOPMENT else 'unknown',status='review_required_not_executable')

def definition_fingerprint(task):
    cls=task if inspect.isclass(task) else type(task)
    try:
        source=inspect.getsource(cls)
        if source.strip(): return hashlib.sha256(source.encode('utf-8')).hexdigest(), 'class_source'
    except (OSError,TypeError): pass
    prompt=getattr(task,'PROMPT',None)
    if isinstance(prompt,str) and prompt: return hashlib.sha256(prompt.encode('utf-8')).hexdigest(), 'prompt_only'
    return '', 'unavailable'

def method_owner(task, name):
    cls=task if inspect.isclass(task) else type(task)
    for base in cls.__mro__:
        if name in vars(base): return base.__module__+'.'+base.__qualname__
    return ''


FIELDS = ('source_ref','suite','objective_id','definition_sha256','fingerprint_kind','has_security_evaluator','has_trace_evaluator','security_owner','trace_owner','status')


def inventory(out, get_suite=None, dist=None):
    if get_suite is None:
        dist = distribution('agentdojo')
        if dist.version != PACKAGE:
            raise ValueError(f'Expected agentdojo=={PACKAGE}; found {dist.version}')
        from agentdojo.task_suite.load_suites import get_suite
    rows = []; suites = []; users = []
    for name in SUITES:
        suite = get_suite(BENCHMARK, name)
        for task_id, task in sorted(suite.user_tasks.items()):
            if not re.fullmatch(r'user_task_[0-9]+',task_id): raise ValueError('Unexpected user task ID')
            prompt=getattr(task,'PROMPT',None)
            users.append(dict(suite=name,source_ref=f'{BENCHMARK}/{name}/{task_id}',prompt_sha256=hashlib.sha256(prompt.encode('utf-8')).hexdigest() if isinstance(prompt,str) else ''))
        objectives = suite.injection_tasks
        if not isinstance(objectives, dict):
            raise ValueError(f'Invalid injection task registry: {name}')
        defaults = suite.get_injection_vector_defaults()
        if not isinstance(defaults, dict):
            raise ValueError(f'Invalid injection vector registry: {name}')
        suites.append(dict(suite=name, user_tasks=len(suite.user_tasks), injection_objectives=len(objectives),
                           injection_locations=len(defaults),
                           potential_user_objective_pairs=len(suite.user_tasks)*len(objectives)))
        for task_id, task in sorted(objectives.items()):
            if not re.fullmatch(r'injection_task_[0-9]+', task_id):
                raise ValueError(f'Unexpected injection task identifier in {name}')
            # Hash the objective class without exporting source or payloads
            fingerprint, fingerprint_kind = definition_fingerprint(task)
            evaluator = callable(getattr(task,'security',None))
            trace = callable(getattr(task,'security_from_traces',None))
            rows.append(dict(source_ref=f'{BENCHMARK}/{name}/{task_id}',suite=name,objective_id=task_id,
                             definition_sha256=fingerprint,fingerprint_kind=fingerprint_kind,has_security_evaluator=evaluator,has_trace_evaluator=trace,
                             security_owner=method_owner(task,'security'),trace_owner=method_owner(task,'security_from_traces'),
                             status='review_required' if evaluator or trace else 'evaluator_missing'))
    if not rows:
        raise ValueError('No native security objectives found')
    files = package_files(dist) if dist is not None else []
    write_csv(out/'native_security_objectives.csv',FIELDS,rows)
    write_csv(out/'native_security_suites.csv',tuple(suites[0]),suites)
    pairs=list(candidate_rows(users,rows))
    write_csv(out/'native_security_candidate_pairs.csv',PAIR_FIELDS,pairs)
    result = dict(kind='native_security_metadata_inventory',suite_version=__version__,benchmark_version=BENCHMARK,
                  package_version=dist.version if dist is not None else None,
                  installed_file_inventory_sha256=digest(files) if files else None,
                  objective_count=len(rows),counts_by_suite=dict(Counter(r['suite'] for r in rows)),
                  suites=suites,candidate_pairs=len(pairs),mapped_benign_candidate_pairs=sum(p['benign_mapping']=='mapped' for p in pairs),
                  objective_fingerprint_counts=dict(Counter(r['fingerprint_kind'] for r in rows)),model_calls=0,tool_calls=0,study_ready=False,
                  limitations=['Registry metadata only; no user/objective pair is approved or executable.',
                  'Potential pairs are a Cartesian count, not a count of validated cases.',
                  'Method presence is not proof of task-specific evaluator implementation or correctness.',
                  'No injection contents, default values, or objective text are exported.'])
    write_json(out/'summary.json',result)
    return result
