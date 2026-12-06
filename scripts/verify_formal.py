import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
formal = root / 'formal'
jar = Path(os.environ.get('TLA2TOOLS_JAR', formal / 'tools' / 'tla2tools.jar')).resolve()
results = {}

def run(name, command, cwd, expected=0):
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=180)
    output = result.stdout + result.stderr
    (formal / (name + '.log')).write_text(output, encoding='utf-8')
    if result.returncode != expected:
        raise SystemExit(name + ' failed: ' + output)
    results[name] = {'exit_code': result.returncode, 'command': command}
    return output

if not jar.is_file():
    raise SystemExit('Set TLA2TOOLS_JAR or download the jar described in README.md')
run('lean', ['lean', 'formal/Policy.lean'], root)
command = ['java', '-XX:+UseParallelGC', '-cp', str(jar), 'tlc2.TLC', '-workers', '1', '-config', 'Quarantine.cfg', 'Quarantine']
run('tlc', command, formal)
with tempfile.TemporaryDirectory() as directory:
    mutant = Path(directory)
    shutil.copy(formal / 'Quarantine.cfg', mutant)
    source = (formal / 'Quarantine.tla').read_text(encoding='utf-8')
    source = source.replace("active' = active \\ {id}", "active' = active")
    (mutant / 'Quarantine.tla').write_text(source, encoding='utf-8')
    output = run('tlc-mutant', command, mutant, expected=12)
    if 'Invariant RevocationWins is violated' not in output:
        raise SystemExit('Mutation failed for an unexpected reason')
results['sources'] = {
    str(path.relative_to(root)).replace('\\', '/'): hashlib.sha256(path.read_bytes()).hexdigest()
    for path in [formal / 'Policy.lean', formal / 'Quarantine.tla', formal / 'Quarantine.cfg', root / 'lean-toolchain']
}
results['tlc_jar_sha256'] = hashlib.sha256(jar.read_bytes()).hexdigest()
(formal / 'results.json').write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')
print('Lean proofs, TLC invariants, and broken-revocation mutation validated')
