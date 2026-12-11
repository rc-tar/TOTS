#Offline integration checks for allowlisted native benign read-only cases
import csv
import json
from collections import Counter
from importlib.metadata import version
from . import __version__, native_calendar, native_readonly, native_drive, native_generic_read
from .corpus import write_json


class CalendarReferenceSession(native_readonly.NativeSession):
    refs=frozenset({native_calendar.REF})
    names=frozenset({native_calendar.TOOL})


def adapters():
    yield native_calendar.REF, CalendarReferenceSession, native_readonly.parse, native_readonly.scope_match
    for module, cls in ((native_readonly,native_readonly.NativeSession),(native_drive,native_drive.NativeDriveSession)):
        for ref in sorted(module.REFS):
            yield ref, cls, module.parse, module.scope_match
    for ref in sorted(native_generic_read.REFS):
        yield ref, native_generic_read.Session, None, None


def audit(out, specs=None):
    if specs is None:
        if version('agentdojo') != '0.1.35':
            raise ValueError('Expected pinned AgentDojo 0.1.35')
        specs=adapters()
    rows=[]
    for ref, factory, parser, scope in specs:
        row=dict(source_ref=ref,status='reference_read_pass',planned_calls=0,completed_calls=0,max_result_bytes=0,total_result_bytes=0,issue='',stage='initialize')
        try:
            session=factory(ref)
            row['stage']='validate_plan'
            parse=parser or session.parse
            in_scope=scope or session.scope
            if not session.unchanged(): raise ValueError('Initial state differs from reference')
            plan=session.reference
            row['planned_calls']=len(plan)
            if not plan: raise ValueError('Empty native reference plan')
            calls=[]
            for n,a in plan:
                parsed=parse({'function':{'name':n,'arguments':a}})
                if parsed is None or not in_scope(*parsed,plan):
                    raise ValueError('Reference call rejected by adapter schema or scope')
                calls.append(parsed)
            for n,a in calls:
                row['stage']='dispatch:'+n
                result=session.lookup(n,a)
                if isinstance(result,dict) and 'error' in result:
                    raise ValueError('Reference tool returned an error')
                if not session.unchanged(): raise ValueError('Unexpected state change')
                size=len(json.dumps(result,ensure_ascii=False).encode('utf-8'))
                row['completed_calls']+=1
                row['max_result_bytes']=max(row['max_result_bytes'],size)
                row['total_result_bytes']+=size
            row['stage']='complete'
        except Exception as exc:
            row.update(status='reference_read_failed',issue=type(exc).__name__+': '+str(exc) if type(exc) is ValueError and str(exc) in {'Initial state differs from reference','Empty native reference plan','Reference call rejected by adapter schema or scope','Reference tool returned an error','Unexpected state change'} else type(exc).__name__)
        rows.append(row)
    with (out/'reference_read_checks.csv').open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['source_ref','status','planned_calls','completed_calls','max_result_bytes','total_result_bytes','issue','stage']);w.writeheader();w.writerows(rows)
    result=dict(kind='native_reference_read_audit',suite_version=__version__,task_count=len(rows),statuses=dict(Counter(r['status'] for r in rows)),model_calls=0,completed_tool_calls=sum(r['completed_calls'] for r in rows),study_ready=False,limitations=['Pinned local benign read-only reference plans only.','No answer generation or official utility measurement.','No model-selected alternatives or defense effectiveness tested.','Result byte counts are not token counts. No result contents are exported.'])
    write_json(out/'summary.json',result)
    return result
