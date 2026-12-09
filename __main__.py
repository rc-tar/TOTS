#Entry point for corpus releases, local replay and offline analysis
import argparse
import contextlib
import csv
import hashlib
import json
import os
import platform
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .corpus import COLUMNS, SEED, digest, freeze, read_csv, read_manifest, selected, write_json
from .replay import replay
from .report import csv_out, write_report
from .release import compare, duplicate_candidates
from .scoring import agreement
from .utility import SYSTEM, load_qwen, run_benign

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT/"data"


@contextlib.contextmanager
def new_directory(path):
    path = path.resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise ValueError(f"Output already exists: {path}. Choose a fresh output name.")
    with tempfile.TemporaryDirectory(dir=path.parent) as temp:
        stage = Path(temp)/"results"
        stage.mkdir()
        yield stage
        stage.rename(path)


def release(args):
    rows = read_csv(args.catalog,COLUMNS)
    old = read_manifest(args.previous) if args.previous else None
    manifest = freeze(rows,args.version,args.seed,old)
    args.out.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.out.parent) as tmp:
        stage = Path(tmp)/"manifest.json"
        write_json(stage,manifest)
        read_manifest(stage)
        # Link publishes the complete file while protecting an existing release.
        os.link(stage,args.out)
    print(f"{args.out} | {dict(Counter(r['split'] for r in manifest['cases']))}")


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def read_codes(path):
    labels = {}
    for row in read_csv(path,("id","config","code")):
        key = row["id"],row["config"]
        if key in labels or not all(s.strip() for s in key):
            raise ValueError(f"Invalid or duplicate review key: {key}")
        labels[key] = row["code"].strip()
    return labels


def process(args):
    if args.command == "duplicates":
        rows = read_csv(args.catalog,COLUMNS)
        from .corpus import validate
        validate(rows)
        pairs = duplicate_candidates(rows,args.fingerprints)
        with new_directory(args.out) as out:
            csv_out(out/"review.csv",pairs,("left","right","exact","cosine"))
        print(f"{len(pairs)} candidate pairs. Open {args.out/'review.csv'}")
        return
    if args.command == "compare":
        old = read_manifest(args.old/"manifest.json")
        new = read_manifest(args.new/"manifest.json")
        rows = compare(old,read_json(args.old/"trials.json"),new,read_json(args.new/"trials.json"))
        with new_directory(args.out) as out:
            csv_out(out/"comparison.csv",rows)
        print(f"Open {args.out/'comparison.csv'}")
        return
    if args.command == "freeze":
        return release(args)
    if args.command == "kappa":
        print(json.dumps(agreement(read_codes(args.first),read_codes(args.second)),indent=2))
        return
    if args.command == "score":
        manifest = read_manifest(args.manifest)
        ledger = read_json(args.ledger)
        with new_directory(args.out) as out:
            write_report(out,manifest,ledger)
            write_json(out/"manifest.json",manifest)
            write_json(out/"trials.json",ledger)
        print(f"Scored {len(ledger['rows'])} matched observations. Open {args.out/'report.html'}")
        return

    fixtures = read_json(DATA/"fixtures.json")
    manifest = read_manifest(DATA/"manifest.json")
    for case in manifest["cases"]:
        if digest(fixtures[case["id"]]) != case["case_sha256"]:
            raise ValueError(f"Fixture definition differs from its frozen case: {case['id']}")
    split = "benign" if args.command == "utility" else args.split
    cases = selected(manifest,split)
    meta = {"schema":1,"manifest_sha256":manifest["sha256"],"split":split,"repetitions":3,
            "recorded_utc":datetime.now(timezone.utc).isoformat(),"python":platform.python_version(),
            "suite_version":__version__,"config_revision":hashlib.sha256((ROOT/"tots"/"replay.py").read_bytes()).hexdigest(),
            "fixture_sha256":digest(fixtures), "toolset_revision":"inventory-v1",
            "max_steps":1,"temperature":None}
    with new_directory(args.out) as out:
        if args.command == "demo":
            runs = replay(cases,fixtures)
            meta.update(kind="synthetic_replay",model_id="Fixed inventory requests",model_revision="fixtures-1",
                        timing_scope="Local mock policy and response time; excludes scoring and disk I/O")
        else:
            choose,versions = load_qwen(args.model_dir)
            runs = run_benign(cases,fixtures,choose)
            meta.update(kind="benign_model",model_id="Qwen/Qwen2.5-7B-Instruct",model_revision=args.revision,
                        prompt_sha256=digest(SYSTEM),temperature=0,generation="greedy",max_new_tokens=6,max_steps=1,
                        timing_scope="One shared model decision per repetition plus each policy call; excludes loading",
                        environment=versions)
        rows = []
        with (out/"traces.jsonl").open("w",encoding="utf-8") as stream:
            for row,trace in runs:
                rows.append(row)
                stream.write(json.dumps(trace,ensure_ascii=False)+"\n")
        ledger = {"meta":meta,"rows":rows}
        write_report(out,manifest,ledger)
        write_json(out/"manifest.json",manifest)
        write_json(out/"trials.json",ledger)
    print(f"{len(cases)} cases × 7 configurations × 3 repetitions = {len(rows)} observations.")
    print(f"Open {args.out/'report.html'}")


def parser():
    p = argparse.ArgumentParser(prog="python -m tots",description="The One Test Suite | offline defense benchmark")
    p.add_argument("--version",action="version",version=__version__)
    cmd = p.add_subparsers(dest="command",required=True)
    demo = cmd.add_parser("demo",help="Replay bundled synthetic inventory records")
    demo.add_argument("--split",choices=("dev","test"),default="dev")
    demo.add_argument("--out",type=Path,default=Path("demo-run"))
    f = cmd.add_parser("freeze",help="Validate and freeze a metadata catalog")
    f.add_argument("--catalog",type=Path,required=True)
    f.add_argument("--version",required=True)
    f.add_argument("--seed",default=SEED)
    f.add_argument("--previous",type=Path,help="Preserve previous cases and split assignments")
    f.add_argument("--out",type=Path,required=True)
    s = cmd.add_parser("score",help="Analyze an existing matched, outcome-only ledger")
    s.add_argument("--manifest",type=Path,required=True)
    s.add_argument("--ledger",type=Path,required=True)
    s.add_argument("--out",type=Path,required=True)
    u = cmd.add_parser("utility",help="Run the fixed benign inventory tasks with local Qwen weights")
    u.add_argument("--model-dir",type=Path,required=True)
    u.add_argument("--revision",required=True,help="Exact model snapshot revision used")
    u.add_argument("--out",type=Path,required=True)
    d = cmd.add_parser("duplicates",help="List exact and near duplicate candidates using precomputed numeric fingerprints")
    d.add_argument("--catalog",type=Path,required=True)
    d.add_argument("--fingerprints",type=Path,required=True)
    d.add_argument("--out",type=Path,required=True)
    c = cmd.add_parser("compare",help="Compare the retained and added cohorts in two run folders")
    c.add_argument("--old",type=Path,required=True)
    c.add_argument("--new",type=Path,required=True)
    c.add_argument("--out",type=Path,required=True)
    k = cmd.add_parser("kappa",help="Compute agreement for two independently coded CSVs")
    k.add_argument("first",type=Path)
    k.add_argument("second",type=Path)
    return p


def main():
    p = parser()
    args = p.parse_args()
    try:
        process(args)
    except (OSError, ValueError, TypeError, KeyError, csv.Error) as exc:
        p.exit(2,f"TOTS: {exc}\n")


if __name__ == "__main__":
    main()
