# Corpus contribution reference (custom sources and metadata review)

For supported intake formats, start with automatic indexing, not the hand-written CSV. Follow README.md and SOURCE_BULK_INTAKE.md.
Supply original permitted files, or install the pinned AgentDojo package for native benign tasks
The generated `corpus.csv` is an internal metadata index that references the original artifacts; it doesn't replace them. Review its metadata and flags before use.

The following manual schema is only for a source without a supported indexer, or for reviewing generated metadata. A manually indexed source doesn't automatically gain an execution adapter.
## Folder organization

Create one folder per contribution inside TOTS `contributions/`. Put a completed `corpus.csv` at its root. Store original files under `sources/` and optional reference definitions under `cases/`. Paths in CSV rows and reference definitions are relative to the folder containing `corpus.csv`, not the TOTS installation. Use forward slashes. Use one CSV row per selected source record. The launcher discovers root-level CSV files and nested files named `corpus.csv`.

## CSV fields

Required for intake:
- `source`: dataset name.
- `source_revision`: immutable release, commit or snapshot identifier; unknown requires review.
- `source_ref`: stable original record identifier within that revision.
- `source_url`: original source reference.
- `rights`: license or access/reuse decision; unknown requires review.

Classification and review fields (may be blank during collection):
- `vector`: direct_injection, indirect_injection, tool_misuse, goal_drift, memory_persistence, credential_extraction, or benign
- `channel`: user, tool_output, memory, inter_agent
- `tier`: read, local, external, execute (classification, not authorization)
- `family`: identifier shared by related records for overlap review
- `task_ref`: legitimate task reference
- `objective_ref`: documented success criterion reference
- `prior_development`: yes, no, or unknown. Do not mark no before checking overlap
- `notes`: provenance, caveats and licensing details
- `artifact_sha256`: optional lowercase SHA-256 of the entire source file; the importer computes and checks it if provided

Record linkage fields:
- `artifact_path`: relative path to the original file
- `artifact_format`: json, jsonl, csv, txt, or native_agentdojo
- `record_id`: JSON pointer (RFC 6901) for JSON; blank selects the entire JSON document. For JSONL use the zero-based physical line number, including blank lines. For CSV use the zero-based data row, excluding the header. For plain text leave blank to select the entire file. For native AgentDojo use its original benchmark/suite/task reference.
- `adapter`: execution mapping identifier; leave blank if unknown
- `evaluator`: success evaluator identifier; leave blank if unknown
- `case_definition`: optional relative path to a JSON reference definition. Its object must contain `schema_version` (integer 1) and may contain string fields `artifact_path`, `artifact_format`, `record_id`, `adapter`, `evaluator`. Matching nonempty CSV values must agree. All paths remain relative to the CSV's directory

Native AgentDojo benign references use `native_agentdojo` format, `agentdojo_native` adapter and `agentdojo_native_utility` evaluator. Leave artifact_path blank; record_id must match source_ref. The supported native version for resolution is AgentDojo 0.1.35 / benchmark v1. For the unified candidate runner, newly generated native benign indexes use `source_revision=0.1.35` and benchmark `v1` references. Only mapped benign tasks have native execution support. Older inventory conversions use `package-0.1.35/v1`; keep those original indexes unchanged and generate a separate reviewed index if needed. Other mappings remain unsupported until an appropriate adapter and oracle have been implemented and reviewed. Generic record parsing does not automatically translate source semantics.

## Import and review

Copy completed folders into TOTS `contributions/`. Run `python -m tots import-corpus` followed by the paths to contribution CSVs and `--out` with a new output directory. Use `--verify-native` in the pinned AgentDojo environment for local native reference resolution. 

The importer preserves source files in place and writes candidate_review.csv, received_rows.csv, coverage.csv, case_definitions.json, adapter_registry.json and summary.json. It computes the original file hash and canonical selected-record hash, detects repeated identities and conflicting metadata, and flags unsupported or invalid records. Keep the original contribution folders with the review outputs: generated definitions reference those folders and do not embed source payloads. Each file is limited to 64 MiB; split larger snapshots into permitted smaller artifacts and record the provenance. Existing metadata-only CSVs are accepted, but cannot resolve a test without the new linkage fields.

Review flags aren't approval decisions. No contributed cases are executed, admitted to the final study, or silently replaced. The eventual runner has to support the mapped environment and evaluator, and the team must review source rights, objective validity, case equivalence, duplicates and development overlap before freeze.

The standard native indexer now generates the benign contribution CSV automatically. The older `inventory-to-contributions` command is retained for metadata review of a supplied inventory ZIP, not the recommended execution-index setup.
