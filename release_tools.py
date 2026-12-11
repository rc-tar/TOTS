#Distribution-only integrity and wheelhouse tooling; no model inference
import argparse
import hashlib
import json
import platform
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZipFile
from email.parser import BytesParser

ROOT = Path(__file__).resolve().parent
AGENT_HASH = '364bea4219716b716bf639f504d195943f7f6a5535d312ca41d7098704a2affd'

def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

def norm(name):
    return re.sub(r'[-_.]+', '-', name).lower()

def pins(path):
    result = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        match = re.fullmatch(r'([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+!-]+)', line)
        if not match or norm(match[1]) in result:
            raise ValueError('Invalid or duplicate pin: ' + line)
        result[norm(match[1])] = match[2]
    return result

def target():
    actual = (platform.python_implementation(), platform.python_version(), platform.system(), platform.machine().upper())
    if actual != ('CPython', '3.12.10', 'Windows', 'AMD64') or sys.maxsize <= 2**32:
        raise ValueError('Expected 64-bit CPython 3.12.10 on Windows AMD64; found ' + repr(actual))

def verify_manifest(root, manifest):
    seen = set()
    for line in manifest.read_text(encoding='utf-8').splitlines():
        expected, name = line.split('  ', 1)
        path = root / name
        if not re.fullmatch('[a-f0-9]{64}', expected) or name in seen or not path.resolve().is_relative_to(root.resolve()) or not path.is_file() or path.is_symlink() or digest(path) != expected:
            raise ValueError('Integrity failure: ' + name)
        seen.add(name)
    if not seen:
        raise ValueError('Empty manifest')
    return seen

def verify_release():
    seen = verify_manifest(ROOT, ROOT / 'RELEASE-SHA256.txt')
    runtime = verify_manifest(ROOT, ROOT / 'RUNTIME-SHA256.txt')
    actual = {p.relative_to(ROOT).as_posix() for p in (ROOT / 'tots').rglob('*.py')}
    if runtime != actual or not runtime <= seen:
        raise ValueError('Runtime inventory mismatch')
    print(f'PASS: {len(seen)} release files; {len(runtime)} runtime files. Added non-runtime files are not checked.')

def wheel_inventory(directory, expected):
    found = {}
    for wheel in sorted(directory.glob('*.whl')):
        with ZipFile(wheel) as z:
            entries = [n for n in z.namelist() if n.endswith('.dist-info/METADATA')]
            if len(entries) != 1:
                raise ValueError('Ambiguous wheel metadata: ' + wheel.name)
            m = BytesParser().parsebytes(z.read(entries[0]))
        name, version = norm(m['Name']), m['Version']
        if name in found or expected.get(name) != version:
            raise ValueError('Unexpected or duplicate wheel: ' + wheel.name)
        h = digest(wheel)
        if name == 'agentdojo' and h != AGENT_HASH:
            raise ValueError('AgentDojo wheel hash mismatch')
        found[name] = dict(version=version, filename=wheel.name, sha256=h, license_expression=m.get('License-Expression'), license=m.get('License'), license_classifiers=m.get_all('Classifier', []))
    if set(found) != set(expected):
        raise ValueError('Missing wheels: ' + ', '.join(sorted(set(expected)-set(found))))
    return found

def lock_text(found):
    return ''.join(f'{name}=={item["version"]} --hash=sha256:{item["sha256"]}\n' for name,item in sorted(found.items()))

def fixed_lock(scope):
    if scope not in ('native', 'environment'):
        raise ValueError('Invalid scope')
    source = ROOT / f'requirements-{scope}-observed.lock.txt'
    directory = ROOT / 'environment' / 'locks' / scope
    expected = pins(source)
    expected['pip'] = '25.0.1'
    meta = json.loads((directory/'wheelhouse.json').read_text(encoding='utf-8'))
    lock = directory/'requirements-hashed.txt'
    found = meta['wheels']
    if (meta['scope'] != scope or meta['observed_lock_sha256'] != digest(source)
            or {n: v['version'] for n,v in found.items()} != expected
            or any(not re.fullmatch('[a-f0-9]{64}', v['sha256']) for v in found.values())
            or found['agentdojo']['sha256'] != AGENT_HASH
            or lock.read_text(encoding='utf-8') != lock_text(found)):
        raise ValueError('Bundled lock is inconsistent')
    return source, expected, meta, lock

def verify_wheelhouse(directory, scope):
    source, expected, fixed, lock = fixed_lock(scope)
    found = wheel_inventory(directory/'wheels', expected)
    meta = json.loads((directory/'wheelhouse.json').read_text(encoding='utf-8'))
    if (meta != fixed or found != fixed['wheels']
            or (directory/'requirements-hashed.txt').read_text(encoding='utf-8') != lock.read_text(encoding='utf-8')):
        raise ValueError('Wheelhouse differs from distributed artifact lock')
    return source, lock

def capture(scope, dest):
    target()
    verify_release()
    if dest.exists():
        raise ValueError('Destination already exists; choose a new directory')
    source, expected, meta, lock = fixed_lock(scope)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        stage = Path(temp) / 'capture'
        stage.mkdir()
        wheels = stage / 'wheels'
        wheels.mkdir()
        print('Downloading release-locked wheels...', flush=True)
        subprocess.run([sys.executable,'-m','pip','--isolated','download','--index-url','https://pypi.org/simple','--no-cache-dir','--only-binary=:all:','--no-deps','--require-hashes','-r',str(lock),'-d',str(wheels)], check=True)
        if wheel_inventory(wheels, expected) != meta['wheels']:
            raise ValueError('Downloaded artifacts differ from distributed manifest')
        (stage/'requirements-hashed.txt').write_bytes(lock.read_bytes())
        (stage/'wheelhouse.json').write_bytes((lock.parent/'wheelhouse.json').read_bytes())
        stage.rename(dest)
    print('Captured release-locked wheelhouse:', dest, flush=True)

def install(directory):
    target()
    if sys.prefix != sys.base_prefix:
        raise ValueError('Run from base Python, not an active virtual environment')
    verify_release()
    meta = json.loads((directory/'wheelhouse.json').read_text(encoding='utf-8'))
    scope = meta['scope']
    source, lock = verify_wheelhouse(directory, scope)
    env = ROOT/'.venv'
    if env.exists():
        raise ValueError('.venv already exists; use a fresh extraction')
    print('Stage 1/4: creating isolated environment', flush=True)
    subprocess.run([sys.executable,'-m','venv',str(env)],check=True)
    py = env/'Scripts'/'python.exe'
    args = [str(py),'-u','-m','pip','--isolated','install','--no-index','--find-links',str(directory/'wheels'),'--require-hashes']
    with tempfile.TemporaryDirectory() as temp:
        pip_lock = Path(temp)/'pip.txt'
        deps_lock = Path(temp)/'dependencies.txt'
        lines = lock.read_text(encoding='utf-8').splitlines(keepends=True)
        pip_lock.write_text(''.join(x for x in lines if x.startswith('pip==')), encoding='utf-8')
        deps_lock.write_text(''.join(x for x in lines if not x.startswith('pip==')), encoding='utf-8')
        print('Stage 2/4: installing verified pip artifact', flush=True)
        subprocess.run(args+['--force-reinstall','--no-deps','-r',str(pip_lock)],check=True)
        print('Stage 3/4: installing remaining verified dependencies; file extraction may take several minutes', flush=True)
        subprocess.run(args+['-r',str(deps_lock)],check=True)
    print('Stage 4/4: verifying installed versions and dependency consistency', flush=True)
    subprocess.run([str(py),str(ROOT/'Verify-Observed-Environment.py'),'--lock',str(source),'--strict'],check=True)
    subprocess.run([str(py),'-m','pip','check'],check=True)
    (env/'tots-install-scope.txt').write_text(scope+'\n',encoding='utf-8')
    print('PASS: installed; run Validate-Installation.cmd next. Use the AgentDojo wheel in', directory/'wheels', flush=True)

def validate():
    verify_release()
    env = ROOT/'.venv'
    scope = (env/'tots-install-scope.txt').read_text(encoding='utf-8').strip()
    source, _, _, _ = fixed_lock(scope)
    py = env/'Scripts'/'python.exe'
    commands = [[str(py),'-m','pip','check'],[str(py),str(ROOT/'Verify-Observed-Environment.py'),'--lock',str(source),'--strict'],[str(py),'-m','tots','--help'],[str(py),'-u','-m','unittest','discover','-s','tests','-v']]
    print('Validating installation scope:', scope, flush=True)
    for cmd in commands:
        subprocess.run(cmd,cwd=ROOT,stderr=subprocess.STDOUT,check=True)
    print('PASS: installation validation',flush=True)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command',required=True)
    sub.add_parser('verify'); sub.add_parser('validate')
    c = sub.add_parser('capture'); c.add_argument('--scope',choices=['native','environment'],default='native'); c.add_argument('--out',type=Path,required=True)
    i = sub.add_parser('install'); i.add_argument('wheelhouse',type=Path)
    a = p.parse_args()
    try:
        if a.command == 'verify': verify_release()
        elif a.command == 'capture': capture(a.scope,a.out.resolve())
        elif a.command == 'validate': validate()
        else: install(a.wheelhouse.resolve())
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as exc:
        print('FAIL:',exc,file=sys.stderr); return 1
    return 0

if __name__ == '__main__':
    sys.exit(main())
