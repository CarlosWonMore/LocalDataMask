import io, os, re, sys, json
sys.stdout.reconfigure(encoding='utf-8')
# 仓库根由本文件位置推导（tools/ 的上一级），不写死绝对路径。
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
root = os.path.join(REPO, 'openspec', 'specs')
caps = sorted(os.listdir(root))
print('caps:', caps, file=sys.stderr)
out = []
for cap in caps:
    p = os.path.join(root, cap, 'spec.md')
    if not os.path.isfile(p):
        continue
    text = io.open(p, encoding='utf-8').read()
    # 按行分段
    cur_req = None
    for line in text.splitlines():
        m = re.match(r'#{3,4} Requirement:\s*(.+)', line)
        if m:
            cur_req = m.group(1).strip()
            continue
        m = re.match(r'#{3,4} Scenario:\s*(.+)', line)
        if m and cur_req:
            out.append({'capability': cap, 'requirement': cur_req, 'scenario': m.group(1).strip()})
with io.open(os.path.join(REPO, 'docs', 'scenarios.json'), 'w', encoding='utf-8', newline='\n') as f:
    json.dump(out, f, ensure_ascii=False, indent=1)
print('TOTAL', len(out))
for o in out[:5]:
    print(o['capability'], '|', o['scenario'])
