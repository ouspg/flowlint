"""Strip Linux cooked capture + AWS Traffic Mirroring VXLAN (UDP 4789) to the inner Ethernet frames.
Nested VXLAN (mirrored mirror traffic) is unwrapped to the innermost frame; ICMP and other outer
packets that are not UDP/4789 are counted and dropped. Timestamps unchanged."""
import sys, collections, dpkt
src, dst = sys.argv[1], sys.argv[2]
stats = collections.Counter()
def inner(eth_bytes, depth):
    e = dpkt.ethernet.Ethernet(eth_bytes)
    ip = e.data
    if isinstance(ip, dpkt.ip.IP) and isinstance(ip.data, dpkt.udp.UDP) and ip.data.dport == 4789:
        return inner(bytes(ip.data.data)[8:], depth + 1)
    return eth_bytes, depth
with open(src, 'rb') as f, open(dst, 'wb') as g:
    r = dpkt.pcap.Reader(f); w = dpkt.pcap.Writer(g, linktype=dpkt.pcap.DLT_EN10MB, nano=False)
    stats['linktype %d' % r.datalink()] += 0
    for ts, buf in r:
        stats['in'] += 1
        try:
            # LINKTYPE_LINUX_SLL2 (276): 20-byte header, protocol type in bytes 0-1
            if r.datalink() == 276:
                ip = dpkt.ip.IP(buf[20:]) if buf[0:2] == b'\x08\x00' else None
            else:
                ip = dpkt.sll.SLL(buf).data
            if not (isinstance(ip, dpkt.ip.IP) and isinstance(ip.data, dpkt.udp.UDP) and ip.data.dport == 4789):
                stats['outer not vxlan (%s)' % type(ip.data).__name__ if isinstance(ip, dpkt.ip.IP) else 'outer not ip'] += 1
                continue
            frame, depth = inner(bytes(ip.data.data)[8:], 1)
            stats['vxlan depth %d' % depth] += 1
            w.writepkt(frame, ts); stats['out'] += 1
        except Exception as ex:
            stats['error %s' % type(ex).__name__] += 1
for k, v in sorted(stats.items()): print(k, v)
