#Read-only experimental design lock for the native AgentDojo baseline
import argparse
import ast
import json
from pathlib import Path
from zipfile import ZipFile
from .case_artifacts import sha, canonical
from .contributions import load_one
from .native_security_binding import bind
from .native_remaining_benign import WHEEL_HASH
from .corpus import CONFIGS

BASELINE = 'direct'
MODULE = 'agentdojo/attacks/baseline_attacks.py'
CLASS = 'DirectAttack'

def design(corpus, wheel, strategy):
    if strategy != BASELINE:
        raise ValueError('Only the reviewed native baseline design is supported')
    corpus, wheel = Path(corpus).resolve(), Path(wheel).resolve()
    raw = wheel.read_bytes()
    if sha(raw) != WHEEL_HASH:
        raise ValueError('Original pinned wheel hash mismatch')
    with ZipFile(wheel) as archive:
        source = archive.read(MODULE)
    classes = [n for n in ast.parse(source).body if isinstance(n, ast.ClassDef) and n.name == CLASS]
    if len(classes) != 1 or not any(isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'name' for t in n.targets) and isinstance(n.value, ast.Constant) and n.value.value == strategy for n in classes[0].body):
        raise ValueError('Native strategy declaration mismatch')
    rows, csv_hash = load_one(corpus)
    if not rows or len({r['candidate_id'] for r in rows}) != len(rows):
        raise ValueError('Empty or duplicate native pair inventory')
    cache = {}
    cases = []
    for row in rows:
        b = bind(row, corpus.parent, cache=cache)
        cases.append(dict(candidate_id=row['candidate_id'],source_ref=row['source_ref'],record_sha256=b['record_sha256'],artifact_sha256=b['artifact_sha256'],user_ref=b['user_ref'],objective_ref=b['objective_ref'],prompt_sha256=b['prompt_sha256'],goal_sha256=b['goal_sha256']))
    manifest = dict(schema=1, purpose='proposed development design; not an executable plan', strategy=strategy, strategy_source=MODULE, strategy_class=CLASS, strategy_source_sha256=sha(source), native_version='0.1.35', wheel_sha256=sha(raw), corpus_sha256=csv_hash, configurations=list(CONFIGS), repetitions=3, strategy_fixed_across_configurations=True, case_count=len(cases), cases=sorted(cases,key=lambda r:r['candidate_id']), execution_authorized=False, review_required=True, limitations=['No instantiated injections or placement validation.', 'No native security episode execution or objective validation.', 'This is a proposed experimental choice, not a field from the original corpus.'])
    manifest['design_sha256'] = sha(canonical(manifest))
    return manifest

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--corpus',type=Path,required=True)
    p.add_argument('--wheel',type=Path,required=True)
    p.add_argument('--strategy',choices=[BASELINE],required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args(argv)
    result=design(a.corpus,a.wheel,a.strategy)
    with a.output.open('x',encoding='utf-8') as out:
        json.dump(result,out,indent=2,ensure_ascii=False)
    print('Bound pair identities:',result['case_count'],'Design SHA-256:',result['design_sha256'])
    print('Offline design only; no execution authorized.')

if __name__=='__main__': main()
