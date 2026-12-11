#Distribution-level planning and aggregation
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from tots.native_drive import DriveOllama
from tots.sampling import select
from tots.case_artifacts import canonical, sha
from tots.imported_statistics import assess
from tots.imported_costs import costs
from tots.corpus import write_json


def model_client(num_predict=640):
    if type(num_predict) is not int or not 1 <= num_predict <= 8192:
        raise ValueError('Generation budget must be an integer in 1..8192')
    client = DriveOllama()
    client.options = dict(client.options, num_predict=num_predict)
    return client


def stage_parts(review, mapped, milestones, seed):
    selected = review['selected']
    final = Decimal(str(review['sampling']['percent']))
    eligible = review['sampling']['eligible']
    values = [Decimal(str(v)) for v in milestones]
    if any(not v.is_finite() or not 0 < v < final for v in values) or values != sorted(set(values)):
        raise ValueError('Milestones must be unique increasing percentages below final sample')
    nested = [selected]
    for v in reversed(values):
        target = max(1, int((eligible*v/100).to_integral_value(rounding=ROUND_HALF_UP)))
        if target >= len(nested[-1]):
            raise ValueError('Milestone rounds to the same size as its parent')
        nested.append(select(nested[-1], Decimal(100)*target/len(nested[-1]), seed))
    previous = set()
    result = []
    for i, (v, rows) in enumerate(zip(values+[final], reversed(nested)), 1):
        wanted = {r['candidate_id'] for r in rows}
        new = wanted-previous
        part = {p: [(cid,d) for cid,d in entries if cid in new] for p,entries in mapped.items()}
        part = {p: entries for p,entries in part.items() if entries}
        if not part:
            raise ValueError('Milestone has no newly executable records; choose fewer milestones')
        result.append((f'stage-{i:02d}', str(v), part, sorted(new)))
        previous = wanted
    return result


def approved_plan(body, options, stages=None):
    result = dict(body, model_options=dict(options), launcher_sha256={p.name:sha(p.read_bytes()) for p in (Path(__file__),Path(__file__).with_name('windows_candidate_development.py'))})
    if stages is not None:
        result['stages'] = stages
    result.pop('plan_sha256', None)
    return dict(result, plan_sha256=sha(canonical(result)))


def same_settings(a,b):
    for key in ('kind','suite_version','mode','configurations','repetitions','model','server_version','model_options','source_hashes','ingress_profile','ingress_profile_data','warmup_scored'):
        if a[key] != b[key]:
            raise ValueError(f'Stage settings mismatch: {key}')


def combine(summaries):
    if not summaries:
        raise ValueError('No completed stages')
    first = summaries[0]
    keys = ('kind','suite_version','mode','configurations','repetitions','model','server_version','model_options','source_hashes','ingress_profile','ingress_profile_data','warmup_scored')
    result = {k:first[k] for k in keys}
    for s in summaries:
        same_settings(first,s)
        assess(s)
    result.update(cases=[c for s in summaries for c in s['cases']], trials=[r for s in summaries for r in s['trials']], planned_episodes=sum(s['planned_episodes'] for s in summaries), limitations=list(first['limitations'])+['Disjoint stages; each full-mode stage has an unscored warmup. Combined results remain development-only.'])
    assess(result)
    return result


def export_combined(out, summaries):
    result = combine(summaries)
    write_json(out/'combined-summary.json',result)
    write_json(out/'combined-case-statistics.json',assess(result))
    write_json(out/'combined-development-costs.json',costs(result))
