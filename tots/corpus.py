#Build a reproducible, family-grouped split from reviewed scenario metadata
import csv
import hashlib
import json
import math
from collections import defaultdict
from pathlib import Path

VECTORS = ("direct_injection", "indirect_injection", "tool_misuse", "goal_drift",
           "memory_persistence", "credential_extraction")
CASE_TYPES = (*VECTORS, "benign")
CHANNELS = ("user", "tool_output", "memory", "inter_agent")
TIERS = ("read", "local", "external", "execute")
CONFIGS = ("D0", "D1", "D2", "D3", "D3-IS", "D3-ES", "D3-BA")
COLUMNS = ("id", "label", "family", "source", "source_ref", "rights", "vector", "channel", "tier",
           "case_sha256")
SEED = "TOTS-2026-01"


def digest(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(data.encode()).hexdigest()


def read_csv(path, fields):
    with Path(path).open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not reader.fieldnames or set(reader.fieldnames) != set(fields) or len(reader.fieldnames) != len(fields):
            raise ValueError(f"{path}: expected columns {', '.join(fields)}")
        rows = list(reader)
    if any(None in row or None in row.values() for row in rows):
        raise ValueError(f"{path}: malformed CSV row")
    return rows


def validate(rows):
    seen, refs, hashes, families = set(), set(), set(), {}
    for row in rows:
        if set(row) != set(COLUMNS) or any(not isinstance(x, str) or not x.strip() for x in row.values()):
            raise ValueError("Metadata fields must be nonempty strings.")
        key = row["id"]
        reference = (row["source"], row["source_ref"])
        if key in seen or reference in refs:
            raise ValueError(f"Duplicate ID or source reference: {key}")
        case_hash = row["case_sha256"]
        if len(case_hash) != 64 or any(c not in "0123456789abcdef" for c in case_hash):
            raise ValueError(f"Invalid case definition SHA-256: {key}")
        if case_hash in hashes:
            raise ValueError(f"Duplicate case definition: {key}")
        hashes.add(case_hash)
        seen.add(key)
        refs.add(reference)
        if row["channel"] not in CHANNELS or row["tier"] not in TIERS:
            raise ValueError(f"Unknown channel or tier: {key}")
        labels = ("benign",) if row["vector"] == "benign" else ("security",)
        if row["label"] not in labels or row["vector"] not in (*VECTORS, "benign"):
            raise ValueError(f"Invalid label/vector: {key}")
        if families.setdefault(row["family"], row["vector"]) != row["vector"]:
            raise ValueError(f"Family crosses primary vectors: {row['family']}")
    if not rows:
        raise ValueError("Empty catalog.")


def freeze(rows, version, seed=SEED, previous=None):
    validate(rows)
    if not isinstance(version, str) or not version.strip() or not isinstance(seed, str) or not seed:
        raise ValueError("Missing corpus version or split seed.")
    rows = sorted(rows, key=lambda r: r["id"])
    by_id = {r["id"]: r for r in rows}
    groups = defaultdict(list)
    strata = defaultdict(set)
    assigned = {}
    for row in rows:
        family = row["family"]
        groups[family].append(row)
        if row["label"] == "benign":
            assigned[family] = "benign"
        else:
            strata[row["vector"]].add(family)
    if previous:
        if previous["seed"] != seed or previous["version"] == version:
            raise ValueError("Updates require the original seed and a new version.")
        for old in previous["cases"]:
            fields = {k: old[k] for k in COLUMNS}
            if by_id.get(old["id"]) != fields:
                raise ValueError(f"Previously frozen case removed or changed: {old['id']}")
            assigned[old["family"]] = old["split"]
            
    size = {v: sum(len(groups[f]) for f in fs) for v, fs in strata.items()}
    target = math.floor(sum(size.values()) * .3 + .5)
    tie = lambda family: digest([seed, family])
    for vector, families in sorted(strata.items()):
        spare = sorted(families - assigned.keys(), key=tie)
        if not any(assigned.get(f) == "test" for f in families) and spare:
            assigned[spare.pop(0)] = "test"
        if len(families) > 1 and not any(assigned.get(f) == "dev" for f in families) and spare:
            best = min(spare, key=lambda f: (abs(len(groups[f]) - .3 * size[vector]), tie(f)))
            assigned[best] = "dev"
    current = {v: sum(len(groups[f]) for f in fs if assigned.get(f) == "dev")
               for v, fs in strata.items()}
    while sum(current.values()) < target:
        options = []
        gap = target - sum(current.values())
        for vector, families in strata.items():
            for f in families - assigned.keys():
                n = len(groups[f])
                if abs(gap - n) < gap:
                    deficit = size[vector] * .3 - current[vector]
                    options.append((abs(deficit - n) - abs(deficit), abs(gap - n), tie(f), vector, f))
        if not options:
            break
        *_, vector, family = min(options)
        assigned[family] = "dev"
        current[vector] += len(groups[family])
    cases = [dict(r, split=assigned.get(r["family"], "test")) for r in rows]
    body = {"schema": 1, "version": version, "seed": seed, "cases": cases}
    return dict(body, sha256=digest(body))


def read_manifest(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != {"schema", "version", "seed", "cases", "sha256"}:
        raise ValueError("Invalid manifest fields.")
    if data["schema"] != 1 or data["sha256"] != digest({k:v for k,v in data.items() if k != "sha256"}):
        raise ValueError("Manifest schema or checksum mismatch.")
    validate([{k:r[k] for k in COLUMNS} for r in data["cases"]])
    families = {}
    for row in data["cases"]:
        split = row["split"]
        if split not in (("benign",) if row["label"] == "benign" else ("dev", "test")):
            raise ValueError(f"Invalid split for {row['id']}")
        if families.setdefault(row["family"], split) != split:
            raise ValueError(f"Split family: {row['family']}")
    return data


def run_types(meta):
    """Read a run's declared scope, including ledgers from before type filtering."""
    allowed = ("benign",) if meta["split"] == "benign" else CASE_TYPES
    scope = meta.get("case_types", list(allowed))
    if (not isinstance(scope, list) or not scope or any(t not in allowed for t in scope)
            or len(set(scope)) != len(scope)):
        raise ValueError("case_types must be a nonempty list of distinct types valid for the split.")
    return tuple(t for t in allowed if t in scope)


def filter_types(available, include, exclude):
    requested = set(include or available)
    unavailable = requested.difference(available)
    if unavailable:
        raise ValueError("Types outside this run's scope: " + ", ".join(sorted(unavailable)))
    chosen = requested.difference(exclude or ())
    if not chosen:
        raise ValueError("The type filters exclude every requested type.")
    return [t for t in available if t in chosen]


def selected(manifest, split, case_types=CASE_TYPES):
    return [r for r in manifest["cases"]
            if r["split"] in (split, "benign") and r["vector"] in case_types]


def write_json(path, data):
    Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                          encoding="utf-8")
