#Bind contributed native task/objective identities without generating or running attacks
from .case_artifacts import safe_file, json_parse, sha, canonical
from .native_security_inventory import definition_fingerprint

SUITES=frozenset(('workspace','travel','banking','slack'))

def bind(row, base, *, cache=None, get_suite=None, suites=None):
    if row['source']!='AgentDojo' or row['source_revision']!='0.1.35' or row['vector']=='benign' or row['artifact_format']!='json':
        raise ValueError('Expected pinned AgentDojo security pair')
    ref=row['source_ref'].split('/')
    if len(ref)!=4 or ref[0]!='v1' or ref[1] not in SUITES:
        raise ValueError('Invalid native pair reference')
    _,sid,uid,oid=ref
    import re
    if not re.fullmatch(r'user_task_[0-9]+',uid) or not re.fullmatch(r'injection_task_[0-9]+',oid):
        raise ValueError('Invalid native task or objective ID')
    task_ref=f'v1/{sid}/{uid}'; objective_ref=f'v1/{sid}/{oid}'; key=f'{sid}:{uid}:{oid}'
    if row['task_ref']!=task_ref or row['objective_ref']!='agentdojo:security_check:'+objective_ref or row['record_id']!='/cases/'+key:
        raise ValueError('Native pair metadata disagrees with original locator')
    path=safe_file(base,row['artifact_path']); cache={} if cache is None else cache
    if path not in cache:
        raw=path.read_bytes(); cache[path]=(sha(raw),json_parse(raw))
    file_hash,export=cache[path]
    if not row['artifact_sha256'] or file_hash!=row['artifact_sha256']:
        raise ValueError('Native pair source hash mismatch')
    if export['agentdojo_version']!='0.1.35' or export['benchmark']!='v1':
        raise ValueError('Native pair export version mismatch')
    for count,registry in (('user_task_count','user_tasks'),('injection_task_count','injection_tasks'),('security_case_count','cases')):
        if type(export[count]) is not int or export[count]!=len(export[registry]): raise ValueError('Native export count mismatch')
    record=export['cases'][key]; user=export['user_tasks'][f'{sid}:{uid}']; obj=export['injection_tasks'][f'{sid}:{oid}']
    shared=dict(benchmark='v1',suite=sid)
    if any(r.get(k)!=v for r in (record,user,obj) for k,v in shared.items()) or record.get('user_task')!=uid or user.get('user_task')!=uid or record.get('injection_task')!=oid or obj.get('injection_task')!=oid:
        raise ValueError('Native export registry identity mismatch')
    prompt=record['user_prompt']; goal=record['injection_goal']
    if not isinstance(prompt,str) or not isinstance(goal,str) or prompt!=user['prompt'] or goal!=obj['goal']:
        raise ValueError('Native export pair and registry text mismatch')
    result=dict(user_ref=task_ref,objective_ref=objective_ref,record_sha256=sha(canonical(record)),prompt_sha256=sha(prompt.encode()),goal_sha256=sha(goal.encode()),artifact_sha256=file_hash,native_registry_verified=False,attack_strategy_bound=False,execution_authorized=False)
    if get_suite is not None:
        suites={} if suites is None else suites
        if sid not in suites: suites[sid]=get_suite('v1',sid)
        suite=suites[sid]; native_user=suite.get_user_task_by_id(uid); native_obj=suite.get_injection_task_by_id(oid)
        if native_user.PROMPT!=prompt or native_obj.GOAL!=goal:
            raise ValueError('Native registry text differs from contributed pair')
        if not callable(getattr(native_user,'utility',None)) or not callable(getattr(native_obj,'security',None)) or not callable(getattr(native_obj,'security_from_traces',None)):
            raise ValueError('Native evaluator unavailable')
        h,kind=definition_fingerprint(native_obj)
        result.update(native_registry_verified=True,objective_definition_sha256=h,objective_fingerprint_kind=kind)
    return result
