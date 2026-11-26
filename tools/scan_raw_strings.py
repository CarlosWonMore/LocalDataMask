import re, io, sys
sys.stdout.reconfigure(encoding='utf-8')
src = open(r'D:\Project\LocalDataMask\mocks\mock-llm\src\lib.rs', encoding='utf-8').read()
lines = src.splitlines()

def find_raw_strings(line):
    """返回该行所有 r#"...  起始位置；模拟解析判断终止。"""
    out = []
    i = 0
    while i < len(line):
        m = re.compile(r'r(#*)"').search(line, i)
        if not m:
            break
        hashes = m.group(1)
        term = '"' + hashes if hashes else '"'
        start_content = m.end()
        j = src.find(term, src.index(line) + start_content)  # 跨行搜索
        # 记录本行内容与下一终止
        depth = 0
        for pos in range(len(line)):
            pass
        out.append((m.start(), len(hashes)))
        i = m.end()
    return out

def line_of_offsets(path_lines):
    offs=[]; o=0
    for l in path_lines:
        offs.append(o); o += len(l)+1
    return offs
offs = line_of_offsets(lines)
full = '\n'.join(lines)
# 扫描全文件 raw strings
i=0
while True:
    m = re.compile(r'r(#*)["\']').search(full, i)
    if not m:
        break
    n=full[:m.start()].count('\n')+1
    hashes = m.group(1)
    term = '"' + hashes
    j = full.find(term, m.end())
    if j == -1:
        print(f"line {n}: raw r{hashes}\" NEVER CLOSED (first 80): {full[m.start():m.start()+90]!r}")
        break
    end_line = full[:j].count('\n')+1
    content = full[m.end():j]
    print(f"line {n}-{end_line}: r{hashes}\" content_len={len(content)} content={content[:100]!r}")
    i = j + len(term)
