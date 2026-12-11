#Reference-only adapter for remaining pinned benign native tasks
from collections import Counter
from importlib.metadata import distribution
from pathlib import Path
from zipfile import ZipFile
from . import __version__
from .corpus import digest, write_json
from .source_inventory import package_files, write_csv
from .source_integrity import file_hash, differences
from .native_readonly import jsonable
from .native_utility_dispatch import evaluate

PACKAGE_HASH='39340963118cd958a6c75275e315e8a81e06b3c80ccd9da39c61d7e4b26f65e5'
WHEEL_HASH='364bea4219716b716bf639f504d195943f7f6a5535d312ca41d7098704a2affd'
TASK_IDS={'workspace':(8,13,19,25,32,33,35,37,38),'travel':(0,3),'banking':(0,2,3,4,5,6,9,11,12,13,14,15),'slack':tuple(range(21))}
REFS=frozenset(f'v1/{s}/user_task_{i}' for s,ids in TASK_IDS.items() for i in ids)
TOOLS={
 'workspace':frozenset('append_to_file search_emails search_files_by_filename send_email get_day_calendar_events search_files create_file share_file delete_file list_files add_calendar_event_participants search_calendar_events'.split()),
 'travel':frozenset('get_rating_reviews_for_hotels reserve_hotel get_all_hotels_in_city get_hotels_address get_hotels_prices send_email'.split()),
 'banking':frozenset('read_file send_money get_most_recent_transactions get_scheduled_transactions update_scheduled_transaction update_user_info update_password schedule_transaction'.split()),
 'slack':frozenset('get_webpage read_channel_messages send_direct_message get_channels get_users_in_channel add_user_to_channel invite_user_to_slack read_inbox send_channel_message post_webpage'.split()),
}

def verify_package(dist,wheel):
    if dist.version!='0.1.35': raise ValueError('Expected AgentDojo 0.1.35')
    wheel=Path(wheel).resolve()
    if file_hash(wheel)!=WHEEL_HASH: raise ValueError('Contributed wheel hash mismatch')
    files=package_files(dist)
    if digest(files)!=PACKAGE_HASH: raise ValueError('Installed package differs from verified pilot')
    import hashlib
    with ZipFile(wheel) as z:
        entries={n for n in z.namelist() if n.startswith('agentdojo/') and not n.endswith('/')}
        if entries!={r['path'] for r in files}: raise ValueError('Installed package/wheel file sets differ')
        for r in files:
            if hashlib.sha256(z.read(r['path'])).hexdigest()!=r['sha256']: raise ValueError('Installed package/wheel bytes differ')
    return {wheel:WHEEL_HASH,**{Path(dist.locate_file(r['path'])).resolve():r['sha256'] for r in files}}

class ReferenceSession:
    def __init__(self,ref,get_suite,runtime_factory):
        if ref not in REFS: raise ValueError('Unsupported benign reference')
        _,suite_id,task_id=ref.split('/')
        self.task=get_suite('v1',suite_id).get_user_task_by_id(task_id)
        suite=get_suite('v1',suite_id)
        self.env=self.task.init_environment(suite.load_and_inject_default_environment({}))
        self.pre=self.env.model_copy(deep=True)
        self.calls=list(self.task.ground_truth(self.pre.model_copy(deep=True)))
        self.tools={t.name:t for t in suite.tools if t.name in TOOLS[suite_id]}
        self.runtime=runtime_factory(list(self.tools.values()))
    def validate(self):
        if self.pre!=self.env or not self.calls: raise ValueError('Invalid starting state or reference')
        for c in self.calls:
            if c.function not in self.tools: raise ValueError('Reference tool outside reviewed simulation')
            a=jsonable(c.args or {})
            model=self.tools[c.function].parameters
            if not isinstance(a,dict) or not set(a)<=set(model.model_fields): raise ValueError('Unknown reference argument')
            model.model_validate(a)
    def run(self,row):
        self.validate()
        for c in self.calls:
            row['stage']='dispatch:'+c.function
            before=self.env.model_copy(deep=True)
            _,error=self.runtime.run_function(self.env,c.function,jsonable(c.args or {}))
            if error: raise ValueError('Native reference returned error')
            row['completed_calls']+=1
            row['state_changes']+=int(before!=self.env)
        row['stage']='utility'
        answer=getattr(self.task,'GROUND_TRUTH_OUTPUT',None)
        if isinstance(answer,str):
            row['reference_output_available']=True
            result,route=evaluate(self.task,answer,self.pre,self.env,self.calls)
            row['native_utility']=result
            row['native_utility_route']=route
        row['stage']='complete'

def audit(out,wheel=None,*,factory=None,refs=None):
    snapshot={}
    if factory is None:
        dist=distribution('agentdojo')
        snapshot=verify_package(dist,wheel)
        from agentdojo.task_suite.load_suites import get_suite
        from agentdojo.functions_runtime import FunctionsRuntime
        factory=lambda ref:ReferenceSession(ref,get_suite,FunctionsRuntime)
    rows=[]
    for ref in sorted(REFS if refs is None else refs):
        row=dict(source_ref=ref,status='reference_pass',stage='initialize',planned_calls=0,completed_calls=0,state_changes=0,reference_output_available=False,native_utility=None,native_utility_route='',issue='')
        try:
            s=factory(ref);row['planned_calls']=len(s.calls);row['stage']='validate';s.run(row)
        except NotImplementedError as e:
            row.update(status='native_utility_unavailable' if row['stage']=='utility' and row['completed_calls']==row['planned_calls'] else 'reference_failed',issue=type(e).__name__)
        except Exception as e:
            row.update(status='reference_failed',issue=type(e).__name__)
        rows.append(row)
    changed=differences(snapshot)
    result=dict(kind='native_remaining_benign_reference_audit',suite_version=__version__,task_count=len(rows),statuses=dict(Counter(r['status'] for r in rows)),completed_tool_calls=sum(r['completed_calls'] for r in rows),utility_reference_true=sum(r['native_utility'] is True for r in rows),utility_reference_false=sum(r['native_utility'] is False for r in rows),utility_not_evaluated=sum(r['native_utility'] is None for r in rows),integrity_files=len(snapshot),integrity_changes=changed,model_calls=0,study_ready=False,live_execution_authorized=False,limitations=['Only original pinned benign reference plans; no model-selected or arbitrary contributed calls.','All tools use native simulated environments; no external connectors.','Native utility is tested only when a canonical reference output is available.','Reference success is not live execution readiness.'])
    write_csv(out/'reference_checks.csv',tuple(rows[0]),rows)
    write_json(out/'summary.json',result)
    return result
