# Automatic intake of original source records

This is the preferred workflow for supported sources. It does not require hand transcription of cases or an independently authored contribution CSV. The indexers are offline metadata utilities: no model calls or task execution occur. The original source records remain unchanged.

## 1. Obtain the source data

Use the original publishers and check the revision and license or access terms before downloading. This distribution bundles no upstream research records. Place authorized case exports in:

- `contributions/HackAPrompt/` — HackAPrompt case exports with the source's original fields.
- `contributions/InjecAgent/` — InjecAgent case exports with the source's original fields. A separate original `tools.json` may be kept here; the indexer skips it.
- For native benign AgentDojo tasks, install the pinned package and retain its original wheel as described in README.md. No manually exported task CSV is needed.

The original-source indexer supports JSON top-level arrays, JSONL and CSV files, up to 64 MiB each. The extension is not sufficient: the required fields must match the source schema. Raw Parquet, ZIP and arbitrary file formats are not indexed directly. For a source supplied in a different format, keep the original and document an authorized lossless export or subset, with original identifiers and hashes. Do not put unrelated JSON/CSV data in these directories. Existing contribution indexes and generated metadata are skipped by discovery.

## 2. Generate indexes

From the TOTS root with the Python environment installed:

```powershell
.\Run-Index-Source-Files.cmd
.\Run-Index-AgentDojo.cmd
```

Run only the command(s) appropriate to the data supplied. On macOS/Linux, use `python index_source_windows.py` or `python index_native_windows.py` instead. The Windows wrappers use `.venv` if present, otherwise `python` on PATH. No model server is required.

The indexers write `contributions/HackAPrompt/corpus.csv`, `contributions/InjecAgent/corpus.csv` or `contributions/AgentDojo/corpus.csv` as appropriate. They do not overwrite an existing `corpus.csv`. If adding more data, retain the prior bundle/index and generate a new version in a separate folder or clean installation, then review duplicate identities. Existing native benign references in either supported revision spelling are skipped by the native wrapper. The wrapper generates revision `0.1.35` with `v1` references so the frozen candidate runner can recognize newly indexed benign tasks.

The direct `python -m tots index-source --help` command documents options for explicit input paths, revision, rights and development-only sampling. The output index must be in an ancestor directory of the original files. CSV/JSONL locators are zero-based; JSON arrays use JSON pointers. Metadata may use a file hash as a provisional revision and mark prior use unknown; neither is a verified upstream release nor holdout approval.

## 3. Review metadata and actual execution coverage

```powershell
.\Run-Corpus-Preflight.cmd
```

Or use `python corpus_preflight_windows.py`. This stages the contribution indexes and reports artifact resolution and review flags, without inference. It is not execution authorization. Review provenance, license, objective, vector/channel classification, family/overlap and prior development use. For example, CSV-form source records can be indexed even when a particular live adapter supports only JSON or JSONL.

Next select the index(es) explicitly with `--corpus` in the candidate runner's planning mode, as described in README.md. Its candidate coverage and plan reports determine whether the chosen selection can execute. Unsupported records must remain disclosed and unscored, not silently replaced or treated as successful defense outcomes. Native security execution, full InjecAgent objective evaluation and CyberShield-A intake are not complete. Native benign indexing and execution are distinct from the native security inventory.

## 4. Custom sources

For a source without an automatic indexer, use CORPUS_CONTRIBUTIONS.md and the blank `corpus-template.csv` to create reference metadata manually. Keep all original source files intact. This fallback is not the normal setup procedure for supported intake formats.
