# Sample every k-th CSV member of remote zips (HTTP Range) and tally the label column.
import sys, io, zipfile, csv, collections
exec(open(sys.argv[1]).read().split('for url in sys.argv')[0])  # RF class from ziplist.py
k = int(sys.argv[2])
for url in sys.argv[3:]:
    z = zipfile.ZipFile(io.BufferedReader(RF(url), 1 << 22))
    names = sorted(i.filename for i in z.infolist() if i.filename.endswith('.csv'))
    for j, n in enumerate(names):
        if j % k: continue
        c = collections.Counter()
        with z.open(n) as f:
            r = csv.reader(io.TextIOWrapper(f, newline=''))
            h = next(r); L = h.index('label')
            for row in r: c[row[L]] += 1
        print(url.rsplit('/', 1)[1], n.rsplit('/', 1)[1], dict(c), flush=True)
