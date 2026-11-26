import io, re, sys
sys.stdout.reconfigure(encoding='utf-8')

def patch(path, fn_names, attr='    #[allow(clippy::too_many_arguments)]'):
    text = io.open(path, encoding='utf-8').read()
    lines = text.splitlines(keepends=True)
    out = []
    done = []
    for i, l in enumerate(lines):
        stripped = l.strip()
        hit = None
        for fn in fn_names:
            if stripped.startswith(f'pub fn {fn}(') or stripped.startswith(f'fn {fn}('):
                hit = fn
                break
        if hit and not lines[max(i-1,0)].strip().startswith('#[allow(clippy::too_many_arguments)]'):
            indent = l[: len(l) - len(l.lstrip())]
            out.append(indent + '#[allow(clippy::too_many_arguments)]\n')
            done.append(hit)
        out.append(l)
    io.open(path, 'w', encoding='utf-8', newline='').write(''.join(out))
    print(path, 'annotated:', done)

patch(r'D:\Project\LocalDataMask\crates\proxy\src\credentials.rs', ['register'])
patch(r'D:\Project\LocalDataMask\crates\proxy\src\tools.rs', ['prepare_args', 'restore_walk', 'chat', 'run_call'])
patch(r'D:\Project\LocalDataMask\crates\store-memory\src\reuse.rs', ['check', 'record'])
patch(r'D:\Project\LocalDataMask\crates\proxy\src\pipeline.rs', ['record_masked_span'])
