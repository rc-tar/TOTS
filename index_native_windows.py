#Generate benign native candidate metadata from the installed pinned package
import csv
import json
import tempfile
import zipfile
from pathlib import Path
from tots.source_inventory import run_inventory
from tots.case_artifacts import inventory_to_rows
from tots.contributions import FIELDS, load_one
from tots.native_source_index import LIVE_DEVELOPMENT

ROOT = Path(__file__).resolve().parent


def write_native_index(inventory, out, existing=()):
    out = Path(out)
    if out.exists():
        raise ValueError('Existing index retained; refusing overwrite')
    rows = inventory_to_rows(inventory, FIELDS)
    seen = set()
    for path in existing:
        for row in load_one(path)[0]:
            if row['source'].casefold() == 'agentdojo' and row['source_revision'] in ('0.1.35', 'package-0.1.35/v1'):
                seen.add(row['source_ref'])
    selected = []
    for row in rows:
        if row['source_ref'] in seen:
            continue
        row['source_revision'] = '0.1.35'
        row['notes'] += '; benchmark v1; candidate metadata only; review rights and prior exposure'
        if row['source_ref'] in LIVE_DEVELOPMENT:
            row['prior_development'] = 'yes'
        selected.append(row)
    if selected:
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open('x', encoding='utf-8-sig', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(selected)
    return {'indexed': len(selected), 'existing_skipped': len(rows)-len(selected), 'model_calls': 0, 'study_ready': False}


def main():
    folder = ROOT / 'contributions'
    out = folder / 'AgentDojo' / 'corpus.csv'
    if out.exists():
        print('Existing AgentDojo corpus.csv retained; no changes.')
        return 0
    existing = sorted(set([*folder.glob('*.csv'), *folder.rglob('corpus.csv')]))
    try:
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            run_inventory(stage, ROOT / 'data' / 'catalog.csv')
            archive = stage / 'inventory.zip'
            with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as z:
                for name in ('summary.json', 'agentdojo_benign_candidates.csv'):
                    z.write(stage / name, name)
            result = write_native_index(archive, out, existing)
        print(json.dumps(result, indent=2))
        print('Candidates only; review rights, prior use and compatibility. No inference.')
    except (ValueError, OSError, KeyError, ImportError, TypeError) as exc:
        print('Native indexing blocked:', exc)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
