from pathlib import Path
import subprocess
from tree_sitter import Language, Parser
import tree_sitter_rust
import tree_sitter_c

root = Path(__file__).resolve().parents[1]
parsers = {
    '.rs': Parser(Language(tree_sitter_rust.language())),
    '.c': Parser(Language(tree_sitter_c.language())),
    '.h': Parser(Language(tree_sitter_c.language())),
}
paths = subprocess.check_output(['git', 'ls-files'], cwd=root, text=True).splitlines()
for name in paths:
    path = root / name
    if path.suffix not in parsers or not path.exists():
        continue
    data = path.read_bytes()
    tree = parsers[path.suffix].parse(data)
    spans = []
    def visit(node):
        if node.type in ('line_comment', 'block_comment', 'comment'):
            spans.append((node.start_byte, node.end_byte))
        else:
            for child in node.children:
                visit(child)
    visit(tree.root_node)
    for start, end in reversed(spans):
        data = data[:start] + bytes(10 if b == 10 else 32 for b in data[start:end]) + data[end:]
    lines = [line.rstrip() for line in data.decode('utf-8').splitlines()]
    output = []
    for line in lines:
        if line or not output or output[-1]:
            output.append(line)
    path.write_text('\n'.join(output).strip() + '\n', encoding='utf-8', newline='\n')
for name in paths:
    path = root / name
    if path.suffix not in ('.toml', '.sh', '.jsonl') or not path.exists():
        continue
    lines = path.read_text(encoding='utf-8').splitlines()
    kept = []
    for line in lines:
        if line.lstrip().startswith('#'):
            if line.startswith('#!') or line.startswith('# expect'):
                kept.append(line)
            continue
        if path.suffix == '.toml' and ' #' in line:
            line = line.split(' #', 1)[0].rstrip()
        kept.append(line)
    path.write_text('\n'.join(kept) + '\n', encoding='utf-8', newline='\n')
