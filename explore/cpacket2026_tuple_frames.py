import sys, dpkt
exec(open('/home/pp/work/frame_depth.py').read().split('with open')[0].replace("want = set(int(x) for x in sys.argv[2].split(','))", ""))
a, ap, b, bp = sys.argv[2], int(sys.argv[3]), sys.argv[4], int(sys.argv[5])
import socket
def inner_tcp(buf):
    """walk like chain() but return the innermost IP (or None) and steps"""
    ip = dpkt.ip.IP(buf[20:]); steps = 0
    while True:
        l4 = ip.data
        if isinstance(l4, dpkt.udp.UDP) and l4.dport == 4789: e = dpkt.ethernet.Ethernet(bytes(l4.data)[8:])
        elif isinstance(l4, dpkt.icmp.ICMP):
            q = getattr(l4.data, 'data', None)
            if not (isinstance(q, dpkt.ip.IP) and isinstance(q.data, dpkt.udp.UDP) and q.data.dport == 4789): return ip, steps, 'icmp-other'
            e = dpkt.ethernet.Ethernet(bytes(q.data.data)[8:])
        else: return ip, steps, type(l4).__name__
        steps += 1
        if not isinstance(e.data, dpkt.ip.IP): return None, steps, 'non-ip'
        ip = e.data
with open(sys.argv[1], 'rb') as f:
    for i, (ts, buf) in enumerate(dpkt.pcap.Reader(f), 1):
        if buf[0:2] != b'\x08\x00': continue
        try: ip, steps, kind = inner_tcp(buf)
        except Exception as ex: continue
        if ip is None or not isinstance(ip.data, dpkt.tcp.TCP): continue
        s, d, t = socket.inet_ntoa(ip.src), socket.inet_ntoa(ip.dst), ip.data
        if {(s, t.sport), (d, t.dport)} == {(a, ap), (b, bp)}:
            fl = ''.join(c for c, bit in zip('FSRPAU', (1, 2, 4, 8, 16, 32)) if t.flags & bit)
            print(i, '%.6f' % ts, 'steps', steps, kind, f'{s}:{t.sport}>{d}:{t.dport}', fl, 'outer', socket.inet_ntoa(dpkt.ip.IP(buf[20:]).src), '>', socket.inet_ntoa(dpkt.ip.IP(buf[20:]).dst))
