import sys, collections, dpkt
sys.argv = sys.argv  # pcap
exec(open('/home/pp/work/frame_depth.py').read().split('with open')[0])
h = collections.Counter()
with open(sys.argv[1], 'rb') as f:
    for ts, buf in dpkt.pcap.Reader(f):
        if buf[0:2] != b'\x08\x00': continue
        try: c = chain(buf[20:])
        except Exception as e: h[('error', type(e).__name__)] += 1; continue
        h[(len(c) - 1, c[-1])] += 1
for k in sorted(h, key=str): print(k, h[k])
