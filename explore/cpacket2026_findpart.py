# Binary-search the Training pcap parts (members in lexicographic order) for one member name.
import sys, io, zipfile
exec(open(sys.argv[1]).read().split('for url in sys.argv')[0])
B, want, lo, hi = sys.argv[2], sys.argv[3], 1, int(sys.argv[4])
def names(i):
    z = zipfile.ZipFile(io.BufferedReader(RF(f'{B}/training_part{i:03d}.zip'), 1 << 16))
    return sorted(n for n in z.namelist() if not n.endswith('/'))
while lo <= hi:
    m = (lo + hi) // 2; ns = names(m); print(m, ns[0].rsplit('/',1)[1], ns[-1].rsplit('/',1)[1], flush=True)
    if any(n.endswith('/' + want) for n in ns): print('FOUND', m); break
    if want < ns[0].rsplit('/', 1)[1] or ns[0].startswith('from-Saturday'): hi = m - 1
    else: lo = m + 1
