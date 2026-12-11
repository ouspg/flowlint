"""Exploratory: one generic check for extractors that cannot tell the two sides of a
host's traffic with itself apart.

    self_rows.py NAME GLOB

A row whose source and destination address are the same (a host talking to
itself on two ports, or pinging itself) has two sides only by port or message
type. An extractor that tells the sides apart by address puts every packet on
one side. Request/reply traffic shows it: a TCP handshake has packets both
ways, and so does an echo exchange.

For each protocol (all rows as one group if there is no protocol column), the
share of rows with no backward packets is compared between self-addressed rows
and the others. Addresses that are masked or not
addresses ('*.*.*.*', empty, 0.0.0.0, ::) are left out. Also counted: TCP
self-addressed rows with no backward packets but two or more SYNs (a SYN and a
SYN-ACK on one side). The verdict is n/a without self-addressed rows, fire if a
protocol's self-addressed rows (10 or more) nearly all (90%) lack a backward side
while fewer than half of its other rows (10 or more) do, info otherwise.
"""
import re
import sys

import duckdb

name, src = sys.argv[1:3]
con = duckdb.connect()
con.execute("set memory_limit='16GB'")
rd = (f"read_parquet('{src}', union_by_name=true)" if src.endswith('.parquet')
      else f"read_csv('{src}', union_by_name=true, sample_size=20000, ignore_errors=true, strict_mode=false)")
con.execute(f"create view t as select * from {rd}")
cols = [c for (c, *_) in con.execute("describe t").fetchall()]
q = lambda c: '"' + c.replace('"', '""') + '"'


def squash(c):
    return re.sub(r"[^a-z0-9]", "", c.lower())


def find(*names):
    """The first of NAMES (in that order of preference) that the table has."""
    by = {squash(c): c for c in cols}
    return next((by[n] for n in names if n in by), None)


sa = find("srcip", "srcaddr", "sourceip", "idorigh", "saddr", "srcipaddr", "originh")
da = find("dstip", "dstaddr", "destinationip", "idresph", "daddr", "dstipaddr", "responh")
pr = find("protocol", "proto", "ipprot")
bw = find("totalbackwardpackets", "totalbwdpackets", "totbwdpkts", "bwdpktcnt", "bwdpktstot", "fmresppkts",
          "dst2srcpackets", "bwdpacketscount", "resppkts", "dpkts", "dstpkts")
syn = find("synflagcount", "synflagcnt", "synflagcounts", "flowsynflagcount", "flagsyn", "bidirectionalsynpackets")
if not (sa and da and bw):
    print(f"{name}: n/a (columns src {sa} dst {da} proto {pr} bwd packets {bw})")
    sys.exit()
okaddr = lambda c: f"""({q(c)}::varchar similar to '[0-9a-fA-F:.]+' and {q(c)}::varchar not in ('0.0.0.0', '::'))"""
con.execute(f"""create temp table s as select {q(pr) + '::varchar' if pr else "'all'"} p, {q(sa)}::varchar = {q(da)}::varchar self,
    try_cast({q(bw)} as double) = 0 oneway, {f'try_cast({q(syn)} as double)' if syn else 'null'} syn from t where {okaddr(sa)} and {okaddr(da)}""")
rows = con.execute("""select p, count(*) filter (where self), count(*) filter (where self and oneway),
    count(*) filter (where not self), count(*) filter (where not self and oneway),
    count(*) filter (where self and oneway and syn >= 2)
    from s group by p having count(*) filter (where self) > 0 order by 2 desc""").fetchall()
print(f"{name}: src {sa}, dst {da}, proto {pr}, bwd packets {bw}" + (f", syn {syn}" if syn else ""))
if not rows:
    print("  no self-addressed rows\n  verdict: n/a")
    sys.exit()
fire = False
for p, ns, ns1, no, no1, synboth in rows:
    s1, o1 = ns1 / ns, (no1 / no if no else 0)
    flag = ns >= 10 and no >= 10 and s1 >= 0.9 and o1 < 0.5  # v4.2: needs other rows to compare with
    fire |= flag
    print(f"  proto {p}: self-addressed {ns} rows, {100 * s1:.1f}% without backward packets; "
          f"others {no} rows, {100 * o1:.1f}%" + (f"; {synboth} one-way self rows with 2+ SYNs" if syn and synboth else "")
          + ("  <-- sides not told apart" if flag else ""))
print(f"  verdict: {'fire' if fire else 'info'}")
