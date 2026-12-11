#Read a completed imported development archive without model calls or source modifications
import argparse, json
from pathlib import Path
from zipfile import ZipFile
from tots.imported_statistics import assess
from tots.corpus import write_json

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--archive',required=True,type=Path)
    p.add_argument('--out',type=Path)
    a=p.parse_args()
    out=a.out or a.archive.with_name(a.archive.stem+'-case-statistics.json')
    if out.exists(): raise ValueError('Output already exists; choose a new --out')
    with ZipFile(a.archive) as z:
        matches=[n for n in z.namelist() if n=='summary.json' or n.endswith('/summary.json')]
        if len(matches)!=1: raise ValueError('Expected one completed summary')
        report=assess(json.loads(z.read(matches[0])))
    write_json(out,report)
    print('Report:',out)
if __name__=='__main__': main()
