import io
p = r'D:\Project\LocalDataMask\mocks\mock-llm\src\lib.rs'
t = io.open(p, encoding='utf-8').read()
n = t.count('\\\\"')  # 字面上是两个反斜杠+引号? python 里 '\\\\"' = \\ + "
# 我们要找文件里真实的: \ \ "
needle = chr(92) + chr(92) + chr(34)
repl = chr(92) + chr(34)
cnt = t.count(needle)
print('double-backslash-quote occurrences:', cnt)
for i, l in enumerate(t.splitlines(), 1):
    if needle in l:
        print(i, l.strip()[:120])
t2 = t.replace(needle, repl)
io.open(p, 'w', encoding='utf-8', newline='').write(t2)
print('normalized')
