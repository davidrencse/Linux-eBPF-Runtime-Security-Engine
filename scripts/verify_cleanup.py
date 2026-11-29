import json
from pathlib import Path
import subprocess
import tomllib
import difflib
from tree_sitter import Language, Parser
import tree_sitter_rust
import tree_sitter_c

root = Path(__file__).resolve().parents[1]
parsers = {'.rs': Parser(Language(tree_sitter_rust.language())),
           '.c': Parser(Language(tree_sitter_c.language())),
           '.h': Parser(Language(tree_sitter_c.language()))}

def tokens(parser, data):
    result = []
    def visit(node):
        if node.type in ('line_comment', 'block_comment', 'comment'):
            return
        if not node.children:
            value = data[node.start_byte:node.end_byte]
            result.append((node.type, value.rstrip() if node.type == 'preproc_arg' else value))
        for child in node.children:
            visit(child)
    visit(parser.parse(data).root_node)
    return result

checked = []
paths = subprocess.check_output(['git', 'ls-files'], cwd=root, text=True).splitlines()
baseline = '64a7cfd0febf5485a7af1ad2538dc5a34d7aaa49'
baseline_paths = subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', baseline], cwd=root, text=True).splitlines()
for name in paths:
    path = root / name
    if not path.exists():
        continue
    if name not in baseline_paths:
        continue
    before = subprocess.check_output(['git', 'show', baseline + ':' + name], cwd=root)
    after = path.read_bytes()
    if path.suffix in parsers:
        a, b = tokens(parsers[path.suffix], before), tokens(parsers[path.suffix], after)
        if a != b:
            print(list(difflib.unified_diff([str(t) for t in a], [str(t) for t in b]))[:30])
            raise AssertionError(name)
        checked.append(name)
    elif path.suffix == '.toml' or path.name == 'Cargo.lock':
        assert tomllib.loads(before.decode()) == tomllib.loads(after.decode()), name
        checked.append(name)
    elif path.suffix == '.sh':
        executable = lambda b: [line.strip() for line in b.splitlines() if line.strip() and (not line.lstrip().startswith(b'#') or line.startswith(b'#!'))]
        assert executable(before) == executable(after), name
        checked.append(name)
    elif path.suffix == '.jsonl':
        executable = lambda b: [line for line in b.splitlines() if line.strip() and (not line.lstrip().startswith(b'#') or line.startswith(b'# expect'))]
        assert executable(before) == executable(after), name
        checked.append(name)
evidence = {'verified_against': baseline, 'files': checked}
(root / 'formal' / 'cleanup.json').write_text(json.dumps(evidence, indent=2) + '\n', encoding='utf-8')
print('Verified unchanged Rust/C tokens, TOML values, and scenario inputs in', len(checked), 'files')
