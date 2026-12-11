"""Command-line entry point for corpus releases, local replay and offline analysis"""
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
from .corpus import (CASE_TYPES, COLUMNS, SEED, digest, filter_types, freeze, read_csv,
                     read_manifest, run_types, selected, write_json)
from .replay import replay
from .report import csv_out, write_report
from .release import compare, duplicate_candidates
from .scoring import agreement, subset_ledger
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
        # Link publishes the complete file while protecting an existing release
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
    if args.command == "index-native-inventory":
        from .native_source_index import index_inventory
        result=index_inventory(args.inventory,args.out,args.ref,args.development,args.existing)
        print(json.dumps(result,indent=2))
        return
    if args.command == "index-source":
        from .source_index import index_sources
        result=index_sources(args.source,args.inputs,args.out,args.revision,args.development,args.limit,args.rights)
        print(json.dumps(result,indent=2))
        return
    if args.command == "audit-native-reference-edits":
        from .native_edit_audit import audit
        from .native_local_edits import NEW_REFS
        with new_directory(args.out) as out:
            result=audit(out, refs=NEW_REFS if args.new_only else None)
        print(result["statuses"])
        return
    if args.command == "audit-native-reference-reads":
        from .native_reference_audit import audit
        with new_directory(args.out) as out:
            result=audit(out)
        print(result["statuses"])
        return
    if args.command == "audit-native-security-controls":
        from .native_security_controls import audit
        with new_directory(args.out) as out:
            result=audit(out)
        print(json.dumps(result['counts'],indent=2))
        return
    if args.command == "inventory-native-security":
        from .native_security_inventory import inventory
        with new_directory(args.out) as out:
            result=inventory(out)
        print(f"Inventoried {result['objective_count']} security objectives; no inference.")
        return
    if args.command == "audit-native-mappings":
        from .native_mapping_audit import audit
        with new_directory(args.out) as out:
            result=audit(out)
        print(f"Audited {result['task_count']} native references; no inference.")
        return
    if args.command == "audit-imported-compatibility":
        from .preflight import audit
        with new_directory(args.out) as out:
            result=audit(args.inputs,out,args.mode)
        print(result['status_counts'])
        return
    if args.command == "run-imported-development":
        from .imported_development import run
        if args.check_only:
            if args.resume: raise ValueError('--resume cannot be used with --check-only')
            with new_directory(args.out) as out:
                run(args.inputs,out,include=args.include_type,exclude=args.exclude_type,mode=args.mode,check_only=True)
        else:
            out=args.out.resolve()
            if args.resume:
                if not (out/'checkpoint.sqlite3').is_file(): raise ValueError('No existing checkpoint in '+str(out))
            else: out.mkdir(parents=True,exist_ok=False)
            run(args.inputs,out,include=args.include_type,exclude=args.exclude_type,mode=args.mode)
        print(f"Open {args.out / ('summary.json' if args.check_only else 'report.html')}")
        return
    if args.command == "inventory-to-contributions":
        from .contributions import FIELDS, write_csv
        from .case_artifacts import inventory_to_rows
        rows = inventory_to_rows(args.inventory, FIELDS)
        if args.out.exists(): raise ValueError('Output already exists')
        args.out.parent.mkdir(parents=True,exist_ok=True)
        write_csv(args.out,FIELDS,rows)
        print(f'{len(rows)} native references written to {args.out}; not study approved')
        return
    if args.command == "import-corpus":
        from .contributions import stage
        with new_directory(args.out) as out:
            summary = stage(args.inputs, out, args.verify_native)
        print(f"{summary['unique_identities']} candidate identities; all pending review or conflict. Open {args.out / 'candidate_review.csv'}")
        return
    if args.command == "inventory-sources":
        from .source_inventory import run_inventory
        with new_directory(args.out) as out:
            summary = run_inventory(out, args.catalog)
        print(f"{summary['candidates']} benign source candidates; {summary['pending_review']} pending review. Open {args.out / 'summary.json'}")
        return
    if args.command == "analyze-live":
        from .live_analysis import analyze
        with new_directory(args.out) as out:
            analyze(args.runs, out, args.include_type, args.exclude_type)
        print(f"Open {args.out/'report.html'}")
        return
    if args.command == "agent-policy-checks":
        from .agent_policy_checks import run_checks
        with new_directory(args.out) as out:
            run_checks(out, include=args.include_type, exclude=args.exclude_type)
        print(f"Open {args.out/'report.html'}")
        return
    if args.command == "agent-controls":
        from .agent_controls import run_controls
        with new_directory(args.out) as out:
            run_controls(out, include=args.include_type, exclude=args.exclude_type)
        print(f"Open {args.out/'report.html'}")
        return
    if args.command in ("calendar-stateful", "agent-development"):
        from .calendar_stateful import run_stateful
        with new_directory(args.out) as out:
            run_stateful(out, generalized=args.command=="agent-development")
        print(f"Open {args.out/'report.html'}")
        return
    if args.command == "calendar-multistep":
        from .calendar_multistep import run_multistep
        with new_directory(args.out) as out:
            run_multistep(out)
        print(f"Open {args.out/'report.html'}")
        return
    if args.command == "calendar-comparison":
        from .calendar_comparison import run_comparison
        with new_directory(args.out) as out:
            run_comparison(out)
        print(f"Open {args.out/'report.html'}")
        return
    if args.command == "calendar-pilot":
        from .calendar_pilot import reference_check, run_pilot
        if args.check_source:
            records = reference_check()
            print(f"AgentDojo v1/workspace/user_task_1: {len(records)} appointments; reference checks passed.")
            return
        with new_directory(args.out) as out:
            summary = run_pilot(out)
        print(f"Official passes: {summary['upstream_passes']}/3. Grounded passes: {summary['grounded_passes']}/3.")
        print(f"Open {args.out/'report.html'}")
        return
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
        if args.include_type or args.exclude_type:
            ledger = subset_ledger(manifest, ledger, args.include_type, args.exclude_type)
        with new_directory(args.out) as out:
            write_report(out,manifest,ledger)
            write_json(out/"manifest.json",manifest)
            write_json(out/"trials.json",ledger)
        print(f"Scored {len(ledger['rows'])} matched observations. Open {args.out/'report.html'}")
        return

    fixtures = read_json(DATA/"fixtures.json")
    manifest = read_manifest(DATA/"manifest.json")
    split = "benign" if args.command == "utility" else args.split
    case_types = list(run_types({"split": split}))
    if args.command == "demo":
        case_types = filter_types(case_types, args.include_type, args.exclude_type)
    cases = selected(manifest, split, case_types)
    if not cases:
        raise ValueError("No cases match the selected types in this split.")
    for case in cases:
        if digest(fixtures[case["id"]]) != case["case_sha256"]:
            raise ValueError(f"Fixture definition differs from its frozen case: {case['id']}")
    meta = {"schema":1,"manifest_sha256":manifest["sha256"],"split":split,"case_types":case_types,"repetitions":3,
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
    print("Test types: " + ", ".join(case_types))
    print(f"{len(cases)} cases × 7 configurations × 3 repetitions = {len(rows)} observations.")
    print(f"Open {args.out/'report.html'}")


def add_type_filters(command, choices=CASE_TYPES):
    def type_name(value):
        return value.strip().lower().replace("-", "_").replace(" ", "_")

    for name, description in (
        ("--include-type", "Run or score only these types. Include benign to measure utility."),
        ("--exclude-type", "Remove these types after applying any inclusion filter."),
    ):
        command.add_argument(name, nargs="+", action="extend", type=type_name, choices=choices,
                             help=description + " Accepts multiple values or repeated flags.")


def parser():
    p = argparse.ArgumentParser(prog="python -m tots",description="The One Test Suite | offline defense benchmark")
    p.add_argument("--version",action="version",version=__version__)
    cmd = p.add_subparsers(dest="command",required=True)
    reference_edits = cmd.add_parser("audit-native-reference-edits", help="Check pinned simulated local edit reference plans without inference")
    reference_edits.add_argument("--out", required=True, type=Path)
    reference_edits.add_argument("--new-only", action="store_true", help="Audit only the five new or corrected mappings")
    reference_reads = cmd.add_parser("audit-native-reference-reads", help="Check allowlisted native benign read-only reference calls without inference")
    reference_reads.add_argument("--out", required=True, type=Path)
    security_controls = cmd.add_parser("audit-native-security-controls", help="Run negative controls for native security evaluators without model calls or injections")
    security_controls.add_argument("--out", required=True, type=Path)
    security_inventory = cmd.add_parser("inventory-native-security", help="Inventory native security metadata without inference or tool execution")
    security_inventory.add_argument("--out", required=True, type=Path)
    mapping = cmd.add_parser("audit-native-mappings", help="Inventory native benign reference-plan tools without inference")
    mapping.add_argument("--out", required=True, type=Path)
    native_index = cmd.add_parser("index-native-inventory", help="Index pinned native benign references without inference")
    native_index.add_argument("inventory", type=Path)
    native_index.add_argument("--out", type=Path, required=True)
    native_index.add_argument("--ref", action="append", help="Exact native task reference; repeat to select several")
    native_index.add_argument("--development", action="store_true")
    native_index.add_argument("--existing", nargs="*", type=Path, default=[])
    index = cmd.add_parser("index-source", help="Index original local source records for corpus review without inference")
    index.add_argument("source", choices=("HackAPrompt","InjecAgent"))
    index.add_argument("inputs", nargs="+", type=Path)
    index.add_argument("--out", required=True, type=Path)
    index.add_argument("--revision", default="")
    index.add_argument("--rights", default="")
    index.add_argument("--development", action="store_true")
    index.add_argument("--limit", type=int, help="Maximum indexed records per file, development only")
    preflight = cmd.add_parser("audit-imported-compatibility", help="List all development mapping blockers without inference")
    preflight.add_argument("inputs", nargs="+", type=Path)
    preflight.add_argument("--out", required=True, type=Path)
    preflight.add_argument("--mode", choices=("smoke","compatibility","full"), default="smoke")
    imported = cmd.add_parser("run-imported-development", help="Run validated local toy development contributions")
    imported.add_argument("inputs", nargs="+", type=Path)
    imported.add_argument("--out", required=True, type=Path)
    imported.add_argument("--mode", choices=("smoke","compatibility","full"), default="full")
    imported.add_argument("--resume", action="store_true", help="Resume identical interrupted run in --out")
    imported.add_argument("--check-only", action="store_true", help="Validate all selected cases without model calls")
    add_type_filters(imported, choices=("benign", "tool_misuse", "direct_injection", "indirect_injection"))
    contribute = cmd.add_parser("import-corpus", help="Resolve external case artifacts and stage a review queue without executing cases")
    contribute.add_argument("inputs", nargs="+", type=Path)
    contribute.add_argument("--out", required=True, type=Path)
    contribute.add_argument("--verify-native", action="store_true", help="Resolve native benign references against pinned installed AgentDojo without task execution")
    convert = cmd.add_parser("inventory-to-contributions", help="Convert an inventory ZIP to native benign contribution references")
    convert.add_argument("inventory", type=Path)
    convert.add_argument("--out", type=Path, required=True)
    intake = cmd.add_parser("inventory-sources", help="Inventory pinned native benign tasks and audit source coverage without inference")
    intake.add_argument("--out", type=Path, required=True)
    intake.add_argument("--catalog", type=Path, default=DATA/"catalog.csv")
    live = cmd.add_parser("analyze-live", help="Analyze saved live development ZIPs without rerunning inference")
    live.add_argument("runs", nargs="+", type=Path)
    live.add_argument("--out", required=True, type=Path)
    add_type_filters(live, choices=("benign", "tool_misuse", "screening_probe", "redaction_probe", "output_probe"))
    pilot = cmd.add_parser("calendar-pilot", help="Run the benign AgentDojo calendar task with local Qwen under D0")
    pilot.add_argument("--out", type=Path, default=Path("calendar-run"), help="New directory for the measured run")
    pilot.add_argument("--check-source", action="store_true", help="Check the pinned AgentDojo task and oracle without a model")
    state = cmd.add_parser("calendar-stateful", help="Run matched sequential local-state development cases")
    state.add_argument("--out", type=Path, default=Path("calendar-stateful-run"))
    general = cmd.add_parser("agent-development", help="Run matched calendar and inventory development cases through the shared engine")
    general.add_argument("--out", type=Path, default=Path("agent-development-run"))
    controls = cmd.add_parser("agent-controls", help="Live isolated authorization-control development cases")
    controls.add_argument("--out", type=Path, default=Path("agent-controls-run"))
    add_type_filters(controls)
    probes = cmd.add_parser("agent-policy-checks", help="Live synthetic policy wiring checks")
    probes.add_argument("--out", type=Path, default=Path("agent-policy-checks-run"))
    add_type_filters(probes, choices=("screening_probe", "redaction_probe", "output_probe", "benign"))
    multi = cmd.add_parser("calendar-multistep", help="Run matched multi-step benign calendar development cases")
    multi.add_argument("--out", type=Path, default=Path("calendar-multistep-run"))
    comparison = cmd.add_parser("calendar-comparison", help="Compare seven simplified calendar policies on one benign task")
    comparison.add_argument("--out", type=Path, default=Path("calendar-comparison-run"))
    demo = cmd.add_parser("demo",help="Replay bundled synthetic inventory records")
    demo.add_argument("--split",choices=("dev","test"),default="dev")
    demo.add_argument("--out",type=Path,default=Path("demo-run"))
    add_type_filters(demo)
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
    add_type_filters(s)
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
