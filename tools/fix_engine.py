import io, sys
sys.stdout.reconfigure(encoding='utf-8')
p = r'D:\Project\LocalDataMask\crates\store-memory\src\engine.rs'
t = io.open(p, encoding='utf-8').read()

start = t.find('    #[test]\n    fn placeholder_zone_preserved_while_fresh_secret_masked()')
assert start > 0
end_marker = '        assert!(!out[23..].contains(PHONE), "新号码必须被遮");\n    }\n'
end = t.find(end_marker, start)
assert end > 0
block = t[start:end + len(end_marker)]
# 该块后面紧跟被吞掉开头的旧 unregistered 函数体（let keys = ... 起）
rest = t[end + len(end_marker):]
assert rest.lstrip('\n').startswith('        let keys = KeyRing::new(b"unit");'), rest[:80]
replacement = '    #[test]\n    fn unregistered_credential_blocked() {\n'
t2 = t[:start] + replacement + rest
io.open(p, 'w', encoding='utf-8', newline='').write(t2)
print('repaired: removed placeholder block, restored unregistered_credential_blocked decl')
