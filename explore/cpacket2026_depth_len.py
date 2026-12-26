# Per decapsulation depth: frame length, bytes left of the innermost IP packet, and whether
# its TCP header is complete; with outer and innermost TTL. Walks layers like frame_depth.py.
import sys, dpkt, collections, struct
def walk(buf):
    """return (steps, innermost IP bytes as captured, outer ttl, last-hop ttl) or None"""
    b = buf[20:]; steps = 0; ttl0 = b[8] if len(b) > 8 else None; last = ttl0
    while True:
        if len(b) < 20 or b[0] >> 4 != 4: return None
        hl = (b[0] & 15) * 4; p = b[9]; l4 = b[hl:]
        if p == 6: return steps, b, ttl0, last
        if p == 17 and len(l4) >= 8 and struct.unpack('!H', l4[2:4])[0] == 4789:
            b = l4[8 + 8 + 14:]                      # UDP, VXLAN, inner Ethernet
        elif p == 1 and len(l4) >= 8 and l4[0] in (3, 11, 12):
            q = l4[8:]                              # quoted IP packet
            if len(q) < 28: return None
            qh = (q[0] & 15) * 4
            if q[9] != 17 or struct.unpack('!H', q[qh + 2:qh + 4])[0] != 4789: return None
            b = q[qh + 8 + 8 + 14:]
        else: return None
        steps += 1; last = b[8] if len(b) > 8 else None
r = collections.defaultdict(collections.Counter); L = collections.defaultdict(list)
for ts, buf in dpkt.pcap.Reader(open(sys.argv[1], 'rb')):
    w = walk(buf)
    if not w: continue
    s, b, t0, t1 = w; hl = (b[0] & 15) * 4
    tcp_ok = len(b) >= hl + 20 and len(b) >= hl + (b[hl + 12] >> 4) * 4
    full = len(b) >= struct.unpack('!H', b[2:4])[0]
    r[s]['frames'] += 1; r[s]['tcp header complete'] += tcp_ok; r[s]['inner packet complete'] += full
    r[s][f'outer ttl {t0}'] += 1; L[s].append((len(buf), len(b)))
for s in sorted(r):
    fl = sorted(x for x, _ in L[s]); il = sorted(y for _, y in L[s])
    ttl = {k: v for k, v in r[s].items() if k.startswith('outer ttl')}
    print(f"depth {s}: frames {r[s]['frames']}, tcp header complete {r[s]['tcp header complete']}, inner complete {r[s]['inner packet complete']},"
          f" frame len min/med/max {fl[0]}/{fl[len(fl)//2]}/{fl[-1]}, inner bytes min/med/max {il[0]}/{il[len(il)//2]}/{il[-1]}, {ttl}")
