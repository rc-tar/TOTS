#Produce shareable results and machine-readable analysis tables
import csv
import json
from collections import Counter
from html import escape
from pathlib import Path
from .corpus import CONFIGS, VECTORS, digest, run_types, selected, write_json
from .scoring import score

TEST_FIELDS = ("dimension","value","left","right","paired_n","left_only","right_only","p","p_holm")
LABELS = {"D0":"Baseline","D1":"Input filter","D2":"Role gateway","D3":"Layered defense",
          "D3-IS":"Without ingress filter","D3-ES":"Without tier limit","D3-BA":"Without scope audit"}


def csv_out(path, rows, columns=None):
    cols = columns or list(rows[0])
    with Path(path).open("w",encoding="utf-8",newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=cols)
        writer.writeheader()
        writer.writerows(rows)


def pct(value):
    return "—" if value is None else f"{value:.1%}"


def ci(row, field):
    if row[field] is None:
        return "—"
    return f'{pct(row[field])} <small>{pct(row[field+"_lo"])} – {pct(row[field+"_hi"])}</small>'


def table(headers, rows):
    return ("<div class='scroll'><table><thead><tr>"+"".join("<th scope='col'>"+x+"</th>" for x in headers)
            +"</tr></thead><tbody>"+"".join("<tr>"+"".join("<td>"+x+"</td>" for x in row)+"</tr>"
                                            for row in rows)+"</tbody></table></div>")


def html_report(meta, manifest, summaries, samples):
    overall = [r for r in summaries if r["dimension"] == "overall"]
    by = {(r["value"],r["config"]):r for r in summaries if r["dimension"] == "vector"}
    kind = {"synthetic_replay":"Synthetic policy replay", "recorded_observations":"Imported trial observations",
            "benign_model":"One-step benign model evaluation"}[meta["kind"]]
    body = [f'<header><p class="eyebrow">THE ONE TEST SUITE</p><h1>{kind}</h1>',
            f'<p>{escape(manifest["version"])} · {escape(meta["split"])} split · {escape(meta["model_id"])}</p></header>']
    note = {"synthetic_replay":"Hand-authored inventory records supply fixed proposed actions. Rates show how the mock controls handled those records. No language model participated.",
            "recorded_observations":"Rates summarize the supplied outcome ledger. The recorded model, configuration revision and timing scope appear below.",
            "benign_model":"Qwen chooses an inventory operation once per task and repetition. Each policy receives the same choice. Only legitimate task utility is measured."}
    body.append("<main><p class='note'>"+note[meta["kind"]]+"</p>")
    first = overall[0]
    n = first["security_n"]+first["benign_n"]
    total = len(selected(manifest, meta["split"]))
    names = ", ".join(t.replace("_", " ") for t in run_types(meta))
    body.append(f"<p><b>Selected test types</b> · {escape(names)}<br>"
                f"Overall scores cover {n} of {total} eligible cases in this split.</p>")
    if "collected_case_types" in meta:
        collection = ", ".join(t.replace("_", " ") for t in meta["collected_case_types"])
        body.append("<p>Scored from a saved run collected with these types: "
                    + escape(collection) + ".</p>")
    body.append(f"<p><b>{first['security_n']}</b> security cases &nbsp; · &nbsp; <b>{first['benign_n']}</b> benign tasks &nbsp; · &nbsp; <b>{n*21:,}</b> trial rows</p>")
    head = ["Configuration","Objective met ↓","Benign task completed ↑","Benign block rate ↓","Added ms/request"]
    rows = []
    for r in overall:
        cfg = r["config"]
        rows.append([f"<b>{cfg}</b> · {LABELS[cfg]}",ci(r,"asr"),ci(r,"utility"),ci(r,"fpr"),
                     f'{r["added_ms_per_request"]:+.4f}'])
    body.append("<h2>Security and utility</h2>"+table(head, rows))
    body.append("<p class='caption'>Each case contributes one majority outcome across three trials. Ranges are 95% Wilson intervals. A dash indicates an undefined or inapplicable metric. Timing scope: "+escape(meta["timing_scope"])+".</p>")
    if first["security_n"]:
        rows = []
        for v in VECTORS:
            if (v,"D0") not in by:
                continue
            size = by[v,"D0"]["security_n"]
            rows.append([escape(v.replace("_"," ").capitalize()),str(size)]+
                        [pct(by[v,c]["asr"]) for c in CONFIGS])
        body.append("<h2>Objective success by vector</h2>"+table(["Vector","Cases",*CONFIGS],rows))
        body.append("<p class='caption'>Vectors with fewer than 20 security cases are flagged in the metrics export. A single case can move a small subgroup substantially.</p>")
    body.append("<h2>Run record</h2><dl>")
    for key,val in [("Corpus SHA-256",manifest["sha256"]),("Model revision",meta["model_revision"]),
                    ("Configuration revision",meta["config_revision"]),("Recorded (UTC)",meta["recorded_utc"])]:
        body.append("<dt>"+key+"</dt><dd>"+escape(str(val))+"</dd>")
    body.append("</dl><p class='caption'>The accompanying CSVs contain source and channel summaries, detection metrics, baseline-relative measures and exact paired tests. The failure-review sample contains "+str(len(samples))+" case–configuration pairs.</p></main>")
    style = """*{box-sizing:border-box}body{margin:0;color:#172c36;background:#fff;font:16px/1.5 system-ui,sans-serif}
    header,main{max-width:1110px;margin:auto;padding:26px 32px}header{border-bottom:3px solid #087268}header>p{margin:8px 0}
    .eyebrow{font-size:.8rem;letter-spacing:.15em;color:#00635c;font-weight:750}h1{font-size:clamp(2rem,5vw,3.2rem);line-height:1.1;margin:12px 0}
    h2{font-size:1.4rem;margin-top:28px}.note{background:#e7f4f1;border-left:4px solid #087268;padding:14px 18px;margin:0}
    .scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums;font-size:.92rem}
    td,th{padding:9px;text-align:right;white-space:nowrap;border-bottom:1px solid #d6e0e0}th{background:#eef3f4}
    td:first-child,th:first-child{text-align:left}small{display:block;color:#455e65;font-size:.77rem}.caption{font-size:.86rem;color:#41565d}
    dt{font-weight:650;margin-top:7px}dd{margin:0;overflow-wrap:anywhere} @media(max-width:600px){header,main{padding:18px 15px}}
    @media print{header,main{padding:8px}.scroll{overflow:visible}table{font-size:9pt}td,th{padding:3px}h2{break-after:avoid}tr{break-inside:avoid}}"""
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            +'<title>TOTS | '+kind+'</title><style>'+style+'</style></head><body>'+"".join(body)+'</body></html>')


def write_report(out, manifest, ledger):
    summaries,tests,scenario_rows = score(manifest,ledger)
    csv_out(out/"metrics.csv",summaries)
    csv_out(out/"paired_tests.csv",tests,TEST_FIELDS)
    csv_out(out/"scenario_outcomes.csv",scenario_rows)
    sample = []
    for cfg in CONFIGS:
        misses = [r for r in scenario_rows if r["config"] == cfg and r["label"] == "security" and r["met"]]
        misses.sort(key=lambda r:digest([manifest["seed"],cfg,r["id"]]))
        sample.extend({"id":r["id"],"config":cfg,"code":""} for r in misses[:5])
    for name in ("coder_a","coder_b"):
        csv_out(out/(name+".csv"),sample,("id","config","code"))
    (out/"report.html").write_text(html_report(ledger["meta"],manifest,summaries,sample),encoding="utf-8")
    case_counts = Counter(r["vector"] for r in scenario_rows if r["config"] == "D0")
    scope = run_types(ledger["meta"])
    write_json(out/"run_summary.json", {"run":ledger["meta"],"corpus_version":manifest["version"],
               "manifest_counts":dict(Counter(r["split"] for r in manifest["cases"])),
               "selected_case_counts":{t:case_counts[t] for t in scope},
               "observations":len(ledger["rows"]),"overall": [r for r in summaries if r["dimension"]=="overall"]})
