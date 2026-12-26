"""Inferred decapsulator for BCCC-cPacket-IDS-2026 pcaps: NTLFlowLyzer d99cd53's own VXLAN logic
(network_flow_capturer.py), applied to SLL2 input and without the hard-coded "10.0." peer filter.
--icmp also unwraps the VXLAN packet quoted in ICMP errors, as NTLFlowLyzer's ICMP branch does
(eth.data.data.data.data.data.data). --passthrough keeps outer packets that are not VXLAN (the
capture host's own traffic), as NTLFlowLyzer does. Writes Ethernet frames with the original
timestamps (a zero Ethernet header is added to passed-through IPv4 packets). --max-depth=N drops
frames needing more than N decapsulation steps (BCCC's release fits N = 4)."""
import sys, collections, dpkt
src, dst = sys.argv[1], sys.argv[2]; with_icmp = '--icmp' in sys.argv; passthrough = '--passthrough' in sys.argv
max_depth = int(next((a.split('=')[1] for a in sys.argv if a.startswith('--max-depth=')), '0'))  # 0: no limit; BCCC's output fits 4
st = collections.Counter()
def vx_payload(ip):
    """VXLAN payload of an outer IP packet, or None (NTL: UDP data, or the ICMP-quoted UDP data)."""
    l4 = ip.data
    if isinstance(l4, dpkt.udp.UDP) and l4.dport == 4789:
        return bytes(l4.data), 'udp'
    if with_icmp and isinstance(l4, dpkt.icmp.ICMP):
        try:
            q = l4.data.data            # Unreach -> quoted IP
            if isinstance(q, dpkt.ip.IP) and isinstance(q.data, dpkt.udp.UDP) and q.data.dport == 4789:
                return bytes(q.data.data), 'icmp'
        except AttributeError:
            pass
    return None, None
with open(src, 'rb') as f, open(dst, 'wb') as g:
    r = dpkt.pcap.Reader(f); w = dpkt.pcap.Writer(g, linktype=dpkt.pcap.DLT_EN10MB)
    for ts, buf in r:
        st['in'] += 1
        if buf[0:2] != b'\x08\x00':
            st['outer not IPv4'] += 1; continue
        try:
            ip = dpkt.ip.IP(buf[20:])
        except Exception:
            st['outer unparsable'] += 1; continue
        pay, how = vx_payload(ip)
        if pay is None:
            st['outer %s, not decapsulated' % type(ip.data).__name__] += 1
            if passthrough:
                w.writepkt(b'\x00' * 12 + b'\x08\x00' + buf[20:], ts); st['passed through'] += 1
            continue
        frame, depth = pay[8:], 1
        while True:                      # nested VXLAN
            try:
                e = dpkt.ethernet.Ethernet(frame)
            except Exception:
                break
            if isinstance(e.data, dpkt.ip.IP):
                p2, _ = vx_payload(e.data)
                if p2 is not None:
                    frame, depth = p2[8:], depth + 1; continue
            break
        if max_depth and depth > max_depth:
            st['dropped, depth %d > %d' % (depth, max_depth)] += 1; continue
        w.writepkt(frame, ts); st['out via %s, depth %d' % (how, depth)] += 1
for k, v in sorted(st.items()): print(k, v)
