import io
p = r'D:\Project\LocalDataMask\mocks\mock-llm\src\lib.rs'
lines = io.open(p, encoding='utf-8').read().splitlines(keepends=True)
hit = None
for i, l in enumerate(lines):
    if 'let mut s = String::from(r#' in l and 'content' in l:
        hit = i
        break
assert hit is not None, 'pattern not found'
print('OLD:', repr(lines[hit]))

# prefix 以 "content": 结束（无开引号），随后 json_str(c) 自己带引号
new = '            let mut s = String::from("{\\"id\\":\\"c-1\\",\\"object\\":\\"chat.completion.chunk\\",\\"choices\\":[{\\"index\\":0,\\"delta\\":{\\"content\":");\n'
lines[hit] = new
print('NEW:', repr(new))
io.open(p, 'w', encoding='utf-8', newline='').write(''.join(lines))
print('patched line', hit + 1)
