# List member names of remote zips using HTTP Range requests (central directory only).
import sys, io, zipfile, urllib.request
class RF(io.RawIOBase):
    def __init__(s, url):
        s.url = url; s.pos = 0; s.cache = {}
        r = urllib.request.urlopen(urllib.request.Request(url, method='HEAD')); s.size = int(r.headers['Content-Length'])
    def seekable(s): return True
    def readable(s): return True
    def tell(s): return s.pos
    def seek(s, o, w=0):
        s.pos = o if w == 0 else s.pos + o if w == 1 else s.size + o; return s.pos
    def readinto(s, b):
        n = min(len(b), s.size - s.pos)
        if n <= 0: return 0
        req = urllib.request.Request(s.url, headers={'Range': f'bytes={s.pos}-{s.pos+n-1}'})
        d = urllib.request.urlopen(req).read(); b[:len(d)] = d; s.pos += len(d); return len(d)
for url in sys.argv[1:]:
    z = zipfile.ZipFile(io.BufferedReader(RF(url), 1 << 20))
    dirs = {}
    for i in z.infolist():
        d = i.filename.rsplit('/', 1)[0] if '/' in i.filename else '.'
        k = dirs.setdefault(d, [0, 0]); k[0] += 1; k[1] += i.file_size
    for d, (n, sz) in sorted(dirs.items()): print(url.rsplit('/', 1)[1], d, n, sz)
