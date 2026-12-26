import sys, dpkt
want = set(int(x) for x in sys.argv[2].split(','))
def chain(ipb):
    """layers from the outer IP down, as NTLFlowLyzer would walk them"""
    out = []; ip = dpkt.ip.IP(ipb)
    while True:
        l4 = ip.data
        if isinstance(l4, dpkt.udp.UDP) and l4.dport == 4789:
            out.append('vx'); e = dpkt.ethernet.Ethernet(bytes(l4.data)[8:])
        elif isinstance(l4, dpkt.icmp.ICMP):
            q = l4.data.data
            if not (isinstance(q, dpkt.ip.IP) and isinstance(q.data, dpkt.udp.UDP) and q.data.dport == 4789):
                out.append('icmp?'); break
            out.append('icmp+vx'); e = dpkt.ethernet.Ethernet(bytes(q.data.data)[8:])
        else:
            out.append(type(l4).__name__); break
        if not isinstance(e.data, dpkt.ip.IP): out.append('non-ip'); break
        ip = e.data
    return out
with open(sys.argv[1], 'rb') as f:
    for i, (ts, buf) in enumerate(dpkt.pcap.Reader(f), 1):
        if i in want:
            c = chain(buf[20:]); print(i, len(buf), 'steps', len(c) - 1, ' > '.join(c))
        if i > max(want): break
