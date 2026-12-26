# Extract one member of a remote zip (HTTP Range) to a local file.
import sys, io, zipfile, shutil
exec(open(sys.argv[1]).read().split('for url in sys.argv')[0])
url, member, out = sys.argv[2:5]
z = zipfile.ZipFile(io.BufferedReader(RF(url), 1 << 22))
n = [x for x in z.namelist() if x.endswith('/' + member)][0]
with z.open(n) as f, open(out, 'wb') as o: shutil.copyfileobj(f, o, 1 << 22)
print(n, z.getinfo(n).file_size, z.getinfo(n).CRC)
