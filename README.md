# TOTS - The One Test Suite | Minimal source distribution

Version 0.3.71 (distribution revision 6; development prototype). This is a clean, corpus-free distribution of the existing runtime, not the complete four-source research experiment or a claim of held-out validation. All `tots/*.py` files are identical to the frozen 25% report pilot release. No corpus records, original dataset files, sample manifests, results, credentials, virtual environment, model weights or third-party wheel are bundled. The tests contain authored regression fixtures, not a research dataset.

## 1. Install

For a hash-verified native installation, follow the Revision 6 workflow in ENVIRONMENT_LOCK.md. The quick offline installation below remains available without third-party dependencies.

Extract to a new folder. For general use, use Python 3.11 or 3.12, 64-bit. For the observed experimental environment, use CPython 3.12.10 on Windows AMD64 and follow ENVIRONMENT_LOCK.md. From the TOTS directory on Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m tots --help
python -m unittest discover -s tests -v
```

On macOS/Linux, activate with `source .venv/bin/activate` instead. The core offline tools use the Python standard library. The Windows launcher is optional; the Python CLI works directly. Revision 5 passed clean native installation and offline tests on Windows AMD64. Revision 6 and the wider environment profile still require Windows installation validation; live inference and other OS/hardware combinations remain unverified.

For local inference, install Ollama separately (https://ollama.com/), start its local server and obtain the model:

```text
ollama pull qwen2.5:7b-instruct-q4_K_M
```

The native runtime uses the localhost Ollama API on port 11434. No hosted LLM API key is required. Model memory and speed vary by hardware. For native benign tasks, also obtain and install the pinned AgentDojo wheel:

```text
python -m pip download --only-binary=:all: --no-deps agentdojo==0.1.35 -d vendor
python -m pip install vendor/agentdojo-0.1.35-py3-none-any.whl
```

The wheel SHA-256 expected by the frozen runtime is `364bea4219716b716bf639f504d195943f7f6a5535d312ca41d7098704a2affd`. The candidate runner verifies the exact wheel and installed package bytes, not only the version number. If the bytes differ, stop and investigate; do not disable verification. The exact observed native Python dependency versions are supplied in `requirements-native-observed.lock.txt`; use the separate clean-install instructions in ENVIRONMENT_LOCK.md to reproduce them instead of the unpinned transitive installation above. Fixed Windows wheel hashes are distributed separately under `environment/locks/`; the portable commands above do not enforce the complete lock. Ollama and model weights are separate.

## 2. First run: isolated benign demonstration

The pinned upstream package provides the calendar task; no locally bundled corpus is needed. Run the native source check first (no inference), then the benign-only policy comparison:

```text
python -m tots calendar-pilot --check-source --out calendar-source-check
python -m tots calendar-comparison --out calendar-check
```

The second command is a legacy integration demonstration with its own limited calendar policies, seven configurations and three repetitions. It is not the unified report-pilot experiment. Results are written locally. Use a fresh output directory each time.

## 3. Add original data (automatic indexing)

You do not need to write a contribution CSV for the supported intake formats. The CSV is an automatically generated internal index, not a replacement for the original dataset.

| Source | What to supply | Intake status | Live evaluation status |
|---|---|---|---|
| AgentDojo benign | Installed pinned package and original wheel (see section 1) | Automatic native inventory | Mapped benign local simulations |
| HackAPrompt | Original case exports in `contributions/HackAPrompt/` | Automatic index | Existing local text evaluator for compatible JSON/JSONL records |
| InjecAgent | Original case exports in `contributions/InjecAgent/` | Automatic index | Offline review only for the general workflow; complete objective evaluation unavailable |
| AgentDojo security / CyberShield-A / other sources | Authorized source artifacts and metadata | No general automatic index | Not supported for live security evaluation in this distribution |

Obtain datasets from their original publishers, check reuse terms, and retain the unmodified artifacts and revision information. The bulk indexer accepts JSON arrays, JSONL and CSV exports that match the source schema, not raw Parquet, arbitrary archives or unrelated metadata. For larger or unsupported files, retain the original snapshot and document any lossless export or permitted subset used for intake. See SOURCE_BULK_INTAKE.md for exact folder names and limitations.

From the TOTS directory on Windows:

```powershell
.\Run-Index-AgentDojo.cmd
.\Run-Index-Source-Files.cmd
.\Run-Corpus-Preflight.cmd
```

Run only the indexers for sources you intend to supply. The first requires the installed AgentDojo package; the second and third do not require Ollama. On other platforms run `python index_native_windows.py`, `python index_source_windows.py` and `python corpus_preflight_windows.py` in the activated environment. The Python scripts are platform-independent despite their historical names.

The indexers create `corpus.csv` in the relevant folder and never overwrite an existing index. The preflight stages original references and review flags; it does not certify that all indexed cases can execute. Review provenance, source revision, rights, classification, objective and prior development exposure. Only custom sources without an indexer require manual metadata entry using `corpus-template.csv` (see CORPUS_CONTRIBUTIONS.md). Keep that index beside its source files.

### Plan an explicit selection

Choose the generated index(es) explicitly with `--corpus` (repeat for multiple). For example, to plan a small benign simulation after native indexing:

```powershell
.\Run-TOTS.cmd --corpus contributions/AgentDojo/corpus.csv --native-wheel vendor/agentdojo-0.1.35-py3-none-any.whl --include-type benign --sample-percent 10 --mode smoke
```

Use `python windows_candidate_development.py` instead of the `.cmd` launcher on other platforms. Supply the same arguments. At least one explicit `--corpus` is required, and `--native-wheel` is required when an AgentDojo source is supplied. No research-project fallback paths are used. This plan-only command performs no model inference. Review `candidate-preflight-coverage.json` and `plan.json` in the printed run directory; the latter records the plan fingerprint when a plan can be constructed. If any selected record is unsupported, resolve the issue or explicitly narrow the scope. For a fully mapped, approved benign selection, repeat the command with `--execute --expected-plan <plan_sha256>` (replace the placeholder with the actual fingerprint). All tools must remain local simulations. Never connect live financial, email or other accounts.

For an adapter compatibility audit, add `--audit-only` to the plan command (or use `Run-Compatibility-Audit.cmd` with the same arguments). This writes `compatibility-audit.json`, including unsupported cases, even if no selected cases can execute. It does not contact Ollama. Native package verification is still required for AgentDojo.

The default sample is 100% of the explicitly supplied corpus after filters. `--sample-percent` can reduce the selection, `--sample-seed` controls deterministic selection, and `--sample-parent-percent` can constrain a smaller sample to an earlier parent sample. `--include-type` and `--exclude-type` can be repeated. `--mode smoke` uses D0/D3 once; `--mode compatibility` uses all seven configurations once; `--mode full` uses all seven three times. Use the same selection and mode when resuming. The exact run directory is printed in the output; resume requires matching plan, source, software and model fingerprints. Excluded cases are not scored as successful defenses.

### Model settings and optional milestones

The unified `Run-TOTS.cmd` / `windows_candidate_development.py` runner defaults to the report pilot settings: `qwen2.5:7b-instruct-q4_K_M`, temperature 0, seed 42, context window 8192, generation budget 640. Set `--num-predict` to change the generation limit (integer 1 through 8192). The offline plan fingerprint binds these options and the launcher code. The run checkpoint additionally binds the installed model digest and Ollama server version. Legacy standalone integration demos keep their original settings.

To plan a nested staged benign evaluation, for example:

```powershell
.\Run-TOTS.cmd --corpus contributions/AgentDojo/corpus.csv --native-wheel vendor/agentdojo-0.1.35-py3-none-any.whl --include-type benign --sample-percent 25 --milestone-percent 10 --mode full
```

Review the complete plan, including stage membership and omissions. For an approved, fully mapped selection, append `--execute --expected-plan` followed by the plan fingerprint. Milestone percentages are absolute percentages of the eligible corpus, must increase strictly, and must be smaller than the final sample. The final selection is partitioned into disjoint nested stages. Rounding may make very small milestones invalid. The runner refuses stages with no executable cases. Staged diagnostics and representative runs are not supported. Each stage writes its own checkpoint and results, and exports an accumulated milestone ZIP with combined case statistics and cost diagnostics. A full-mode stage has one unscored warmup. Resume using the exact same settings and original root run directory; stage checkpoints prevent repeated completed episodes. An explicitly partial selection remains partial at every milestone; percentages refer to candidate membership, not live coverage. Combined summaries require disjoint complete episode grids and matching model, server, runtime and settings.


## 4. Inspect results

The candidate runner writes a dated directory and ZIP, including coverage, source integrity, plan, checkpoint, traces, summary, case statistics, timing and an HTML report on completion. Inspect `candidate-coverage.json`, `original-integrity.json`, `summary.json`, `case-statistics.json`, and `report.html`. Native and strict utility are separate outcomes. Use the existing offline scoring and corpus freeze commands described in STUDY_FORMAT.md; its references to historical example files are illustrative and those files are not included. `study-catalog-template.csv` is a header-only catalog for that separate metadata/scoring workflow.

## 5. Scope and reproducibility

- This is the existing local development runtime. It supports mapped benign AgentDojo simulations and the existing text-only HackAPrompt local evaluation adapter. Its local text metrics are not certified official competition scores. InjecAgent diagnostics are not objective success measurements. AgentDojo security execution and complete InjecAgent objective evaluation are unfinished.
- This package is for generic user-supplied inputs, not an exact reproduction of the team's report pilot. The study-specific launchers and fixed sample manifests are deliberately excluded. The unified runner matches the report pilot model options by default (640 generation tokens, 8192 context). The report's exact sample and model fingerprints must accompany any future replication release. The observed Python dependency versions and original environment capture are now included; a hash-verified native clean installation passed on Windows for Revision 5; Revision 6 and the wider profile remain pending. The generic staging mechanism does not ship the research manifests.
- The original source files remain immutable; derived mapping overlays and reports are separate. Do not treat development observations as independent held-out results.
- The argument-fidelity regression test is restored against the general launcher. One project-specific launcher test remains omitted; distribution tests cover explicit corpus selection, model options, compatibility audit, nested staging and combined reports. Legacy fixture-dependent tests may skip when the historical data is absent.
- No public redistribution license for TOTS has been selected in the supplied release. Confirm authorship, license and third-party terms before publishing. Obtain all upstream data and model weights separately under their own terms.
