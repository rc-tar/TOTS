#Check observed Python pins without installing or modifying packages
import argparse
import importlib.metadata as metadata
from pathlib import Path
import platform
import sys

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, default=Path(__file__).resolve().parent / "requirements-native-observed.lock.txt")
    parser.add_argument("--strict", action="store_true", help="Reject additional distributions other than pip")
    args = parser.parse_args()
    pins = {}
    for raw in args.lock.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name, sep, version = line.partition("==")
        if not sep or not name or not version or name in pins:
            parser.error("Invalid or duplicate pin: " + line)
        pins[name] = version
    issues = []
    if metadata.version("pip") != "25.0.1":
        issues.append("pip: expected 25.0.1, found " + metadata.version("pip"))
    expected = ("CPython", "3.12.10", "Windows", "AMD64")
    observed = (platform.python_implementation(), platform.python_version(), platform.system(), platform.machine().upper())
    if observed != expected:
        issues.append("Platform mismatch: expected " + repr(expected) + "; found " + repr(observed))
    for name, expected_version in sorted(pins.items()):
        try:
            installed = metadata.version(name)
        except metadata.PackageNotFoundError:
            installed = None
        if installed != expected_version:
            issues.append(f"{name}: expected {expected_version}, found {installed}")
    normalize = lambda name: name.lower().replace("_", "-").replace(".", "-")
    extras = sorted({normalize(d.metadata["Name"]) for d in metadata.distributions() if d.metadata["Name"]} - {normalize(name) for name in pins})
    print(f"Checked {len(pins)} exact version pins.")
    print("Additional distributions: " + (", ".join(extras) or "none"))
    if args.strict and set(extras) - {"pip"}:
        issues.append("Unexpected distributions: " + ", ".join(sorted(set(extras)-{"pip"})))
    for issue in issues:
        print(issue)
    print("PASS" if not issues else "FAIL")
    return int(bool(issues))

if __name__ == "__main__":
    sys.exit(main())
