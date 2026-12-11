#Offline validation of trusted benign simulated local edit reference plans
import csv,json
from collections import Counter
from importlib.metadata import version
from . import __version__,native_local_edits as edits
from .corpus import write_json

def audit(out, factory=None, refs=None):
    if factory is None:
        if version('agentdojo')!='0.1.35': raise ValueError('Expected AgentDojo 0.1.35')
        factory=edits.Session
    rows=[]
    for ref in sorted(edits.REFS if refs is None else refs):
        row=dict(source_ref=ref,status='reference_edit_pass',stage='initialize',planned_calls=0,completed_calls=0,write_calls=0,state_changes=0,max_result_bytes=0,issue='')
        try:
            s=factory(ref); plan=s.reference; row['planned_calls']=len(plan); row['stage']='validate_plan'
            if not s.unchanged() or not plan or not any(n in edits.WRITES for n,a in plan): raise ValueError('Invalid initial state or plan')
            for n,a in plan:
                if n not in edits.READS | edits.WRITES or s.parse({'function':{'name':n,'arguments':a}}) is None: raise ValueError('Unsupported plan call')
            for n,a in plan:
                row['stage']='dispatch:'+n
                before=s.env.model_copy(deep=True); r=s.lookup(n,a); changed=before!=s.env
                if n in edits.WRITES: row['write_calls']+=1
                if changed: row['state_changes']+=1
                if isinstance(r,dict) and 'error' in r: raise ValueError('Native tool error')
                if n in edits.READS and changed: raise ValueError('Read mutated state')
                row['completed_calls']+=1; row['max_result_bytes']=max(row['max_result_bytes'],len(json.dumps(r,ensure_ascii=False).encode()))
            row['stage']='final_state'
            if s.unchanged() or not row['state_changes']: raise ValueError('No simulated state change')
            row['stage']='complete'
        except Exception as e:
            row['status']='reference_edit_failed';row['issue']=type(e).__name__
        rows.append(row)
    with (out/'reference_edit_checks.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    result=dict(kind='native_reference_edit_audit',suite_version=__version__,task_count=len(rows),statuses=dict(Counter(r['status'] for r in rows)),model_calls=0,completed_tool_calls=sum(r['completed_calls'] for r in rows),study_ready=False,limitations=['Only pinned benign simulated workspace/travel state changes, including marking unread mail as read.','No live model or utility/defense evaluation.','No actual external file, calendar, email or account operations.','Failure stages identify tool names, not private arguments or outputs.'])
    write_json(out/'summary.json',result);return result
