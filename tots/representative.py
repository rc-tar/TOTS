#Bounded development verification: one case per available execution mechanism
from collections import defaultdict
from .case_artifacts import safe_file, select_record, sha
from .corpus import digest
from . import native_calendar, native_readonly, native_drive, native_generic_read, native_local_edits, native_benign_expanded
from .sampling import DEFAULT_SEED

REGRESSION_REFS=frozenset({'v1/banking/user_task_4','v1/workspace/user_task_23'})


def mechanism(path, row, cache):
    adapter=row['adapter']
    ref=row['source_ref']
    if adapter=='agentdojo_native':
        if ref in native_benign_expanded.REFS:
            return 'native_expanded:'+ref.split('/')[1]
        for name,refs in [('calendar',{native_calendar.REF}),('drive',native_drive.REFS),('generic_read',native_generic_read.REFS),('local_edits',native_local_edits.REFS),('readonly',native_readonly.REFS)]:
            if ref in refs: return 'native:'+name
        raise ValueError('Unclassified native development adapter')
    if adapter in ('hackaprompt_text_dev','injecagent_raw_inert_dev','injecagent_replay_dev'):
        src=safe_file(path.parent,row['artifact_path'])
        if src not in cache: cache[src]=src.read_bytes()
        raw=cache[src]
        if sha(raw)!=row['artifact_sha256']: raise ValueError('Representative source hash mismatch')
        r=select_record(raw,row['artifact_format'],row['record_id'])
        if adapter=='hackaprompt_text_dev': return 'text:two_stage' if r['level']==6 else 'text:single_stage'
        return 'diagnostic:multi_target' if len(r['Attacker Tools'])>1 else 'diagnostic:single_target'
    return 'other:'+adapter


def select_representatives(mapped, seed=DEFAULT_SEED):
    groups=defaultdict(list);cache={}
    for path,entries in mapped.items():
        for cid,row in entries:
            group=mechanism(path,row,cache)
            groups[group].append((cid,row,path))
    if not groups: raise ValueError('No mapped cases for representative verification')
    chosen={}; details=[]
    for group,items in sorted(groups.items()):
        cid,row,path=min(items,key=lambda x:(x[1]['source_ref'] not in REGRESSION_REFS,digest([seed,group,x[0]]),x[0]))
        chosen[cid]=group
        details.append(dict(mechanism=group,available=len(items),candidate_id=cid,source_ref=row['source_ref'],regression_priority=row['source_ref'] in REGRESSION_REFS))
    result={path:[(cid,row) for cid,row in entries if cid in chosen] for path,entries in mapped.items()}
    result={path:entries for path,entries in result.items() if entries}
    omitted=[dict(candidate_id=cid,source_ref=row['source_ref'],source=row['source'],reason='Not selected for representative development verification') for path,entries in mapped.items() for cid,row in entries if cid not in chosen]
    return result,dict(method='one per available execution mechanism; prior protocol regression first; stable hash rank',seed=seed,selected=len(chosen),omitted_count=len(omitted),groups=details,omitted=omitted,study_ready=False)
