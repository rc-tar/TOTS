# Reproducing the observed Python environment (revision 6)

Target: 64-bit CPython 3.12.10 on Windows AMD64, pip 25.0.1. The original experimental environment capture is preserved in `environment/` with its original fingerprints. The observed pins are unchanged.

| Scope | Non-pip pins | Wheel artifacts | Purpose |
|---|---:|---:|---|
| native | 73 | 74 | Native benchmark execution |
| environment | 78 | 79 | Observed environment, including NumPy, pandas, PyArrow, python-dateutil and tzdata |

Neither profile includes scikit-learn; optional classifier training is outside these locks. The environment profile adds Parquet support, not classifier training. Other platforms need separate verified locks.

## Preferred locked install

Extract into a fresh directory. Do not activate an existing virtual environment. From the directory containing `Verify-Release.py`, run in PowerShell:

```powershell
python Verify-Release.py
python Capture-Wheelhouse.py --scope native --out wheelhouse-native
.\Install-Locked.cmd wheelhouse-native
.\Validate-Installation.cmd 2>&1 | Tee-Object -FilePath validation-results.txt
$LASTEXITCODE
```

For the wider observed environment use `--scope environment --out wheelhouse-full` and `Install-Locked.cmd wheelhouse-full` instead, in a separate fresh extraction.
Validation automatically selects the installed scope. Exit code zero indicates success. Previously captured Revision 5 wheelhouses may be reused by passing an absolute path to the installer; no need to download them again. Do not copy an old `.venv`. Supply the actual verified AgentDojo wheel from the selected wheelhouse's `wheels` directory to runners requiring `--native-wheel`.

Capture downloads only binary wheels with the distributed hash lock enforced; it does not generate new trusted hashes. Install independently compares wheel bytes and metadata to the bundled manifest, then installs without index access. The bundled pip artifact is installed separately before the other dependencies, including when the bootstrap pip has the same version. This intentionally retains artifact verification. If a wheel is unavailable or mismatched, stop; do not replace pins or regenerate the release lock. A failed install may leave a partial `.venv`; use another fresh extraction. No model inference is performed by these commands. The release checksum list detects accidental changes, not malicious replacement of the manifest and files together; compare the ZIP hash against a trusted copy.

## Lock provenance and evidence

- `requirements-native-observed.lock.txt` and `requirements-environment-observed.lock.txt`: original version pins.
- `environment/locks/{native,environment}/requirements-hashed.txt`: fixed wheel hashes, including pip.
- `environment/locks/{native,environment}/wheelhouse.json`: wheel filenames, hashes and declared license metadata.
- `environment/observed-environment.json` and `environment/CAPTURE-SHA256.txt`: original observed installation capture and provenance hashes.
- `environment/windows-native-validation-rev5.json`: summarized Windows validation evidence (Revision 5, 231 passed, 7 skipped, no failures).

The artifact hashes were collected from newly downloaded Windows candidate wheels on 2026-12-11. They do not prove byte identity with the original experiment's installation artifacts. Revision 5 native installation passed on Windows; Revision 6 installation and the environment profile still require target-platform validation. The release contains no dependency wheels. Ollama and model weights are separate; exact server version and model digest remain to be verified from experiment run metadata. No study corpus or experiment results are included.
