def luhn(s):
    t = 0
    for i, ch in enumerate(s[::-1]):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        t += n
    return t % 10 == 0

samples = ["1380013800012", "1717000000001", "9999000000000004", "9999000000000000", "20250115123456789"]
for s in samples:
    print(s, "len=", len(s), "luhn=", luhn(s))
