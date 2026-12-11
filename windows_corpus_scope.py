#Plan candidate scope without inference or changes to contribution files
import argparse
import shutil
from datetime import datetime
from pathlib import Path
from tots.corpus_scope import scope
from tots.sampling import DEFAULT_SEED
from tots.corpus import CASE_TYPES, CHANNELS, TIERS, write_json, digest
from tots.case_artifacts import sha
ROOT=Path(__file__).resolve().parent


def main():
    p=argparse.ArgumentParser(description=__doc__)
    selection=p.add_mutually_exclusive_group(required=True)
    selection.add_argument('--corpus',action='append',type=Path,help='Select exact candidate CSVs; repeat for each file')
    selection.add_argument('--all-inventories',action='store_true',help='Explicitly scan all corpus.csv files, including development inventories')
    for name, choices in [('type',CASE_TYPES),('channel',CHANNELS),('tier',TIERS)]:
        for prefix in ('include','exclude'):
            p.add_argument('--'+prefix+'-'+name,action='append',choices=choices)
    p.add_argument("--sample-percent",type=float,default=100)
    p.add_argument("--sample-seed",default=DEFAULT_SEED)
    p.add_argument("--sample-parent-percent",type=float,default=100)
    a=p.parse_args()
    paths=[(ROOT/x).resolve() for x in a.corpus] if a.corpus else sorted((ROOT/'contributions').rglob('corpus.csv'))
    before={x:sha(x.read_bytes()) for x in paths}
    result=scope(paths,a.include_type,a.exclude_type,a.include_channel,a.exclude_channel,a.include_tier,a.exclude_tier,sample_percent=a.sample_percent,sample_seed=a.sample_seed,sample_parent_percent=a.sample_parent_percent)
    if any(sha(x.read_bytes())!=h for x,h in before.items()):
        raise ValueError('Contribution CSV changed during scope review')
    result['selection_mode']='all_inventories' if a.all_inventories else 'explicit_csvs'
    result['scope_sha256']=digest({k:v for k,v in result.items() if k!='scope_sha256'})
    out=ROOT/('corpus-scope-run-'+datetime.now().strftime('%Y%m%d-%H%M%S-%f'));out.mkdir()
    write_json(out/'summary.json',result)
    write_json(out/'integrity.json',dict(contribution_csvs_unchanged=True,files=len(before)))
    print('Selected:',result['selected_candidates'],'/',result['total_candidates'],'; no inference.')
    print('Vector counts:',result['selected_counts']['vector'])
    print('Channel counts:',result['selected_counts']['channel'])
    print('Results ZIP:',shutil.make_archive(str(out),'zip',root_dir=ROOT,base_dir=out.name))

if __name__=='__main__': main()
