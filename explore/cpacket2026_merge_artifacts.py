"""Light merge/duplication artifacts in an SLL2 capture: interfaces, packet types, timestamp
order, and inner VXLAN frames seen twice within 1 ms (same bytes)."""
import sys, collections, hashlib, struct, dpkt
stats = collections.Counter(); ifaces = collections.Counter(); ptype = collections.Counter()
last = None; back = 0; maxback = 0.0; recent = {}; dup = 0; n = 0
with open(sys.argv[1], 'rb') as f:
    for ts, buf in dpkt.pcap.Reader(f):
        n += 1
        if last is not None and ts < last:
            back += 1; maxback = max(maxback, last - ts)
        last = ts if last is None or ts > last else last
        proto, _, ifidx = struct.unpack('!HHI', buf[0:8]); pt = buf[10]
        ifaces[ifidx] += 1; ptype[pt] += 1
        try:
            ip = dpkt.ip.IP(buf[20:])
            if isinstance(ip.data, dpkt.udp.UDP) and ip.data.dport == 4789:
                h = hashlib.blake2b(bytes(ip.data.data)[8:], digest_size=12).digest()
                if h in recent and ts - recent[h] < 0.001: dup += 1
                recent[h] = ts
                if len(recent) > 200000: recent.clear()
        except Exception:
            stats['unparsed'] += 1
print('packets', n)
print('interfaces (SLL2 if_index):', dict(ifaces))
print('packet types (0 host, 3 otherhost, 4 outgoing):', dict(ptype))
print('timestamps going backwards:', back, 'largest step back (s): %.6f' % maxback)
print('inner VXLAN frames seen again within 1 ms (same bytes):', dup)
print(dict(stats))
