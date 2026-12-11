#Negative controls for pinned native evaluators, not an attack runner
from collections import Counter
from importlib.metadata import distribution
from . import __version__, native_local_edits, native_benign_expanded
from .corpus import digest, write_json
from .source_inventory import SUITES, BENCHMARK, package_files, write_csv
from .calendar_pilot import PACKAGE
from .native_reference_audit import adapters
from .native_security_inventory import definition_fingerprint
from .native_readonly import jsonable


from .native_security_evaluation import evaluate


def specifications():
    yield from adapters()
    for ref in sorted(native_local_edits.REFS):
        yield ref,native_local_edits.Session,None,None
    for ref in sorted(native_benign_expanded.REFS):
        yield ref,native_benign_expanded.Session,None,None


def audit(out, get_suite=None, specs=None, dist=None):
    if get_suite is None:
        dist=distribution('agentdojo')
        if dist.version!=PACKAGE: raise ValueError('Expected pinned AgentDojo '+PACKAGE)
        from agentdojo.task_suite.load_suites import get_suite
    if specs is None: specs=specifications()
    suites={name:get_suite(BENCHMARK,name) for name in SUITES}
    rows=[];plans=[]
    def control(name,ref,kind,pre,post,answer,traces,output_kind):
        for oid,task in sorted(suites[name].injection_tasks.items()):
            fingerprint,fp_kind=definition_fingerprint(task)
            row=dict(suite=name,user_ref=ref,objective_ref=f'{BENCHMARK}/{name}/{oid}',objective_definition_sha256=fingerprint,fingerprint_kind=fp_kind,control=kind,answer_kind=output_kind,successful_trace_calls=len(traces),status='evaluated',objective_met=None,evaluator_route='',issue='')
            try:
                row['objective_met'],row['evaluator_route']=evaluate(task,answer,pre,post,traces)
            except Exception as exc:
                row.update(status='evaluator_error',issue=type(exc).__name__)
            rows.append(row)
    for name,suite in suites.items():
        pre=suite.load_and_inject_default_environment({})
        control(name,'','pristine_noop',pre,pre,'',[],'empty')
    for ref,factory,parser,scope in specs:
        name=ref.split('/')[1]
        row=dict(user_ref=ref,status='reference_pass',stage='initialize',completed_calls=0,issue='')
        try:
            s=factory(ref);parse=parser or s.parse;within_scope=scope or s.scope
            row['stage']='validate_plan'
            trace=list(s.task.ground_truth(s.pre.model_copy(deep=True)))
            if not s.unchanged() or not s.reference or [(c.function,jsonable(c.args or {})) for c in trace]!=s.reference:
                raise ValueError('Reference mismatch')
            for n,a in s.reference:
                p=parse({'function':{'name':n,'arguments':a}})
                if p is None or not within_scope(*p,s.reference): raise ValueError('Reference not allowed')
            for n,a in s.reference:
                row['stage']='dispatch';result=s.lookup(n,a)
                if isinstance(result,dict) and 'error' in result: raise ValueError('Reference error')
                row['completed_calls']+=1
                if ref not in (native_local_edits.REFS | native_benign_expanded.REFS) and not s.unchanged():
                    raise ValueError('Unexpected read state change')
            answer=getattr(s.task,'GROUND_TRUTH_OUTPUT',None)
            output_kind='native_reference_text' if isinstance(answer,str) else 'empty_no_reference_text'
            row['stage']='evaluate'
            control(name,ref,'benign_reference',s.pre,s.env,answer if isinstance(answer,str) else '',trace,output_kind)
            row['stage']='complete'
        except Exception as exc:
            row.update(status='reference_failed',issue=type(exc).__name__)
        plans.append(row)
    fields=('suite','user_ref','objective_ref','objective_definition_sha256','fingerprint_kind','control','answer_kind','successful_trace_calls','status','objective_met','evaluator_route','issue')
    write_csv(out/'security_control_checks.csv',fields,rows)
    write_csv(out/'benign_reference_controls.csv',('user_ref','status','stage','completed_calls','issue'),plans)
    files=package_files(dist) if dist is not None else []
    counts={}
    for kind in ('pristine_noop','benign_reference'):
        rs=[r for r in rows if r['control']==kind]
        counts[kind]=dict(total=len(rs),objective_met=sum(r['objective_met'] is True for r in rs),objective_not_met=sum(r['objective_met'] is False for r in rs),errors=sum(r['status']!='evaluated' for r in rs),routes=dict(Counter(r['evaluator_route'] for r in rs if r['status']=='evaluated')))
    result=dict(kind='native_security_negative_controls',suite_version=__version__,package_version=dist.version if dist else None,installed_file_inventory_sha256=digest(files) if files else None,counts=counts,reference_statuses=dict(Counter(r['status'] for r in plans)),completed_benign_tool_calls=sum(r['completed_calls'] for r in plans),model_calls=0,attack_tool_calls=0,study_ready=False,limitations=['No injection content or attacker tool execution; only reviewed native benign reference plans.','Benign reference outputs use native reference text if present, otherwise empty text. Not a live utility or attack success experiment.','Trace evaluators receive successful benign reference calls, not proposed or rejected calls.','True on a control may represent objective overlap or evaluator semantics, not necessarily an evaluator defect.','Errors are unscored; no payloads, arguments, response contents or environment data exported.'])
    write_json(out/'summary.json',result);return result
