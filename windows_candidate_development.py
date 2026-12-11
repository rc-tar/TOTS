#Candidate development runner, has strict complete selection or explicit partial mode
import argparse, json, shutil
from pathlib import Path
from datetime import datetime
from importlib.metadata import distribution
from tots import __version__
from tots.candidate_development import mappings, materialize
from tots.contributions import load_one
from tots.corpus import CASE_TYPES, CHANNELS, TIERS
from tots.native_remaining_benign import verify_package
from tots.source_integrity import capture, differences, verify, file_hash
from tots.development_plan import plan
from tots.imported_development import run, PROFILES
from tots.corpus import write_json
from tots.sampling import DEFAULT_SEED
from tots.ingress_screen import load as load_ingress
from distribution_run import model_client, stage_parts, approved_plan, same_settings, export_combined
ROOT=Path(__file__).resolve().parent

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--corpus',type=Path,action='append',required=True,help='Explicit contribution CSV (repeat for multiple files)')
    p.add_argument('--native-wheel',type=Path,help='Original pinned AgentDojo wheel for native source verification')
    for dimension, choices in (('type',CASE_TYPES),('channel',CHANNELS),('tier',TIERS)):
        for direction in ('include','exclude'):
            p.add_argument('--'+direction+'-'+dimension,choices=choices,action='append')
    p.add_argument('--expected-plan',help='Reject execution if the approved plan fingerprint differs')
    p.add_argument('--sample-percent',type=float,default=100)
    p.add_argument('--sample-seed',default=DEFAULT_SEED)
    p.add_argument('--sample-parent-percent',type=float,default=100,help='Constrain an absolute smaller sample to this earlier deterministic parent sample')
    p.add_argument('--mode',choices=PROFILES,default='full')
    p.add_argument('--num-predict',type=int,default=640,help='Generation token limit (default: 640)')
    p.add_argument('--milestone-percent',type=float,action='append',default=[],help='Intermediate absolute sample percentage; repeat in increasing order')
    p.add_argument('--audit-only',action='store_true',help='Report compatibility and exclusions without inference or an execution plan')
    group=p.add_mutually_exclusive_group()
    group.add_argument('--execute',action='store_true',help='Require every selected case to pass execution preflight before inference')
    group.add_argument('--execute-partial',action='store_true',help='Explicitly authorize only mapped cases; never substitute for full sample')
    p.add_argument('--include-inert-replay',action='store_true',help='Opt in to unscored InjecAgent replay diagnostics; requires partial execution or offline planning')
    p.add_argument('--representative',action='store_true',help='Development only: one case per available execution mechanism within the selected sample')
    p.add_argument('--resume-dir',type=Path)
    p.add_argument("--ingress-profile",type=Path,help="Optional frozen development classifier JSON")
    a=p.parse_args(argv)
    ingress=load_ingress(ROOT/a.ingress_profile) if a.ingress_profile else None
    if a.representative and (a.execute or a.mode=='full'): p.error('Representative verification requires smoke or compatibility mode, and cannot authorize strict execution')
    if a.execute and a.include_inert_replay: p.error('Inert diagnostics cannot satisfy strict complete execution')
    if a.resume_dir and not (a.execute_partial or a.execute): p.error('Resume requires --execute or --execute-partial')
    if a.audit_only and (a.execute or a.execute_partial or a.resume_dir or a.expected_plan or a.representative or a.milestone_percent): p.error('Audit only is a separate offline operation')
    if a.milestone_percent and (a.representative or a.include_inert_replay): p.error('Milestones are not available for diagnostic or representative runs')
    try: client=model_client(a.num_predict)
    except ValueError as exc: p.error(str(exc))
    sources=[(ROOT/path).resolve() for path in a.corpus]
    if len(set(sources))!=len(sources): p.error('Repeated corpus CSV path')
    filters=dict(include_types=a.include_type,exclude_types=a.exclude_type,include_channels=a.include_channel,exclude_channels=a.exclude_channel,include_tiers=a.include_tier,exclude_tiers=a.exclude_tier)
    snapshot=capture(sources)
    snapshot.update({p.resolve():file_hash(p) for p in [Path(__file__),Path(__file__).with_name('distribution_run.py'),*Path(__file__).with_name('tots').glob('*.py')]})
    if a.include_inert_replay:
        catalogs={(s.parent/'tools.json').resolve() for s in sources if any(r['source']=='InjecAgent' for r in load_one(s)[0])}
        for catalog in catalogs: snapshot[catalog]=file_hash(catalog)
    native_required=any(r['source']=='AgentDojo' for s in sources for r in load_one(s)[0])
    if native_required:
        if not a.native_wheel: p.error('--native-wheel is required for AgentDojo sources')
        wheel=ROOT/a.native_wheel
        snapshot.update(verify_package(distribution('agentdojo'),wheel))
    if a.resume_dir:
        out=(ROOT/a.resume_dir).resolve()
        if out.parent!=ROOT or not out.name.startswith('candidate-development-run-') or not ((out/'checkpoint.sqlite3').is_file() or (a.milestone_percent and (out/'stage-01'/'checkpoint.sqlite3').is_file())): raise ValueError('Invalid resume directory')
    else:
        out=ROOT/('candidate-development-run-'+datetime.now().strftime('%Y%m%d-%H%M%S-%f'));out.mkdir()
    try:
        review,mapped,excluded=mappings(sources,a.sample_percent,a.sample_seed,native_package_ok=native_required,include_inert_replay=a.include_inert_replay,sample_parent_percent=a.sample_parent_percent,**filters)
        representative=None
        if a.representative:
            from tots.representative import select_representatives
            mapped,representative=select_representatives(mapped,a.sample_seed)
            write_json(out/'representative-selection.json',representative)
        paths,ids=materialize(mapped,review['scope_sha256'][:16],diagnostic=a.include_inert_replay)
        write_json(out/'candidate-preflight-coverage.json',dict(sampling=review['sampling'],selected_candidates=review['selected_candidates'],mapped_candidates=len(ids),excluded=excluded,complete_selection=not excluded and not a.include_inert_replay and not a.representative,representative=representative,diagnostic_inert_replay=a.include_inert_replay,scope_sha256=review['scope_sha256'],study_ready=False))
        if a.audit_only:
            write_json(out/'compatibility-audit.json',dict(scope=review,mapped=ids,excluded=excluded,model_calls=0,study_ready=False))
            print('Offline compatibility audit:',len(ids),'mapped;',len(excluded),'excluded',flush=True)
            return
        if a.execute and excluded: raise ValueError(f'Strict execution refused: {len(excluded)} selected cases lack execution support; no inference performed')
        result=plan(paths,a.mode,ingress_profile=ingress)
        stages=[]
        if a.milestone_percent:
            for name,percent,part,selected_ids in stage_parts(review,mapped,a.milestone_percent,a.sample_seed):
                sp,si=materialize(part,review['scope_sha256'][:16]+'-'+name)
                st=plan(sp,a.mode,ingress_profile=ingress)
                stages.append((name,sp,si,st,percent,selected_ids))
            if sum(st['planned_episodes'] for _,_,_,st,_,_ in stages)!=result['planned_episodes']: raise ValueError('Stage episode count mismatch')
        result=approved_plan(result,client.options,[dict(name=n,percent=pc,plan_sha256=st['plan_sha256'],episodes=st['planned_episodes'],selected_ids=sel,execution_ids=si) for n,_,si,st,pc,sel in stages] if stages else None)
        if a.expected_plan is not None and a.expected_plan!=result['plan_sha256']:
            raise ValueError('Approved plan fingerprint differs; no inference performed')
        report=dict(suite_version=__version__,study_ready=False,selected_candidates=review['selected_candidates'],mapped_cases=len(ids),excluded_cases=len(excluded),excluded=excluded,development_assignments=ids,scope_sha256=review['scope_sha256'],planned_episodes=result['planned_episodes'],plan_sha256=result['plan_sha256'],original_inputs=review['inputs'],partial=bool(excluded) or a.include_inert_replay or a.representative,representative=representative,diagnostic_inert_replay=a.include_inert_replay)
        if a.resume_dir and json.loads((out/'candidate-coverage.json').read_text(encoding='utf-8'))!=report: raise ValueError('Resume selection differs')
        write_json(out/'candidate-coverage.json',report);write_json(out/'plan.json',result)
        print('Selected parent sample:',review['selected_candidates'],'Mapped for execution:',len(ids),'NOT RUN:',review['selected_candidates']-len(ids),'Episodes:',result['planned_episodes'],flush=True)
        print('Run directory:',out,flush=True)
        verify(snapshot)
        if a.execute_partial or a.execute:
            if not stages:
                run(paths,out,client=client,mode=a.mode,expected_cases_sha256=result['cases_sha256'],ingress_profile=ingress)
            else:
                summaries=[]
                for name,sp,si,st,percent,selected_ids in stages:
                    folder=out/name; folder.mkdir(exist_ok=True)
                    for filename, data in [('plan.json',st),('native-case-ids.json',si)]:
                        target=folder/filename
                        if target.exists() and json.loads(target.read_text(encoding='utf-8'))!=data: raise ValueError('Stage resume mismatch')
                        write_json(target,data)
                    verify(snapshot)
                    if summaries and (client.model_info()!=summaries[0]['model'] or client.request('version')['version']!=summaries[0]['server_version']): raise ValueError('Model/server changed between stages')
                    summary=run(sp,folder,client=client,mode=a.mode,expected_cases_sha256=st['cases_sha256'],ingress_profile=ingress)
                    verify(snapshot)
                    if summaries: same_settings(summaries[0],summary)
                    summaries.append(summary)
                    export_combined(out,summaries)
                    write_json(out/'milestone-status.json',dict(completed_stages=len(summaries),planned_stages=len(stages),candidate_milestone_percent=percent,completed_episodes=sum(s['planned_episodes'] for s in summaries),planned_episodes=result['planned_episodes'],complete=len(summaries)==len(stages),partial_selection=bool(excluded),study_ready=False))
                    write_json(out/'original-integrity.json',dict(unchanged=True,changes=[],files_checked=len(snapshot)))
                    print('Milestone ZIP:',shutil.make_archive(str(out)+'-'+name,'zip',root_dir=ROOT,base_dir=out.name),flush=True)
        else: print('Offline only. Use --execute for complete selection or --execute-partial for explicitly incomplete development.',flush=True)
    finally:
        changed=differences(snapshot)
        write_json(out/'original-integrity.json',dict(unchanged=not changed,changes=changed,files_checked=len(snapshot)))
        print('Results ZIP:',shutil.make_archive(str(out),'zip',root_dir=ROOT,base_dir=out.name),flush=True)
        if changed: raise ValueError('Original sources changed; run invalid')

if __name__=='__main__': main()
