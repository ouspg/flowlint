# Count outer IPv4 direction of VXLAN frames: is the capture host the outer source or destination?
import sys, dpkt, socket, collections
S = sys.argv[1]
for f in sys.argv[2:]:
    c = collections.Counter()
    for ts, buf in dpkt.pcapng.Reader(open(f, 'rb')) if open(f, 'rb').read(4) == b'\n\r\r\n' else dpkt.pcap.Reader(open(f, 'rb')):
        try: ip = dpkt.ip.IP(buf[20:])
        except Exception: c['unparsed'] += 1; continue
        if isinstance(ip.data, dpkt.udp.UDP) and 4789 in (ip.data.dport, ip.data.sport):
            s, d = socket.inet_ntoa(ip.src), socket.inet_ntoa(ip.dst)
            c['sensor is outer dst' if d == S else 'sensor is outer src' if s == S else 'neither'] += 1
    print(f, dict(c))
