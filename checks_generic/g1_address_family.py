"""Generic check (v4; v4.1: no verdict without a protocol column, two-way rows only): one generic
check for address-family bugs (C2, C3, C22, C23).

    family_diff.py NAME GLOB

For TCP and UDP separately, compares every numeric column between IPv6 and IPv4
rows, with no knowledge of the extractor. Flagged: a column that is zero for
(nearly) all IPv6 rows but not for IPv4 (C2, C23); a time-like column (IPv4
median above 1e8, an epoch time in some unit) whose IPv6 median is 100 or more
times smaller or larger (C22: both families share one capture window, so
traffic cannot explain it; durations and IATs are not compared, since they
depend on the traffic); protocol 0 on IPv6 rows (C3; hop-by-hop options, never
a transport protocol). The address and protocol columns are found
by their values, not their names. Prints one line per flagged column and a
verdict.
"""

import re


CHECK = "address_family"


def run(con):
    name = CHECK
    out = []
    for obj in ("t", "k", "g"):  # names reused across the generic checks, as a table or a view
        for kind in ("table", "view"):
            try:
                con.execute(f"drop {kind} if exists {obj}")
            except Exception:
                pass

    def print(*a, **k):  # the script's report lines become the check's detail
        out.append(" ".join(str(x) for x in a))

    con.execute("create or replace temp table t as select * from rawt using sample 400000 rows (reservoir, 7)")
    cols = con.execute("describe t").fetchall()
    txt = [c for c, ty, *_ in cols if ty == 'VARCHAR']
    num = [c for c, ty, *_ in cols if re.match(r'(BIG|SMALL|TINY|U)?INT|DOUBLE|FLOAT|DECIMAL|HUGEINT', ty)]


    def share(expr):
        return con.execute(f"select avg(({expr})::int) from t").fetchone()[0] or 0


    # address column: the text column whose values most often look like IP addresses
    ip_re = r"^([0-9]{1,3}\.){3}[0-9]{1,3}$|^[0-9a-fA-F:]+:[0-9a-fA-F:.]*$"
    addr = max(txt, key=lambda c: share(f"regexp_matches(\"{c}\", '{ip_re}')"), default=None)
    if addr is None or share(f"regexp_matches(\"{addr}\", '{ip_re}')") < 0.5:
        print(f"{name}: n/a (no address column)"); return _result(out)
    v6 = share(f"contains(\"{addr}\", ':')")
    if v6 == 0 or v6 == 1:
        print(f"{name}: n/a (one address family only, IPv6 share {v6:.2f})"); return _result(out)
    # protocol column: the column (any type) holding 6/17 or tcp/udp for most rows
    def protoish(c):
        return share(f"lower(\"{c}\"::varchar) in ('6','17','tcp','udp','1','58','icmp','0')")
    named = [c for c, *_ in cols if re.search(r'^proto|protocol$', c, re.I)]
    pc = max(named or [c for c, *_ in cols], key=protoish)
    # v4.1: a column of zeros is not a protocol column (HIKARI-2021 has none; v4.0 took a flag count)
    if share(f"lower(\"{pc}\"::varchar) in ('6','17','tcp','udp')") < 0.5:
        print(f"{name}: n/a (no protocol column; best candidate {pc})"); return _result(out)
    # v4.1: compare the families on two-way rows only, where a backward packet count exists. One-way
    # traffic (IPv6 multicast in CIC-IDS2017) has zero backward columns in any extractor; an
    # extractor that zeroes a family's fields zeroes them on two-way rows too.
    bk = [c for c in num if re.search(r'bwd|resp|dst2src|backward', c, re.I) and re.search(r'pkt|packet', c, re.I)
          and not re.search(r'len|byte|size|rate|/s|iat|mean|std|max|min|avg', c, re.I)]
    twoway = f"\"{bk[0]}\" > 0" if bk else "true"
    if bk:
        print(f"    two-way rows: {bk[0]} > 0")
    P = {'tcp': "('6','tcp')", 'udp': "('17','udp')"}
    hits = []
    for pn, pv in P.items():
        for c in num:
            if c == pc or re.search(r'port|label', c, re.I):
                continue
            timeish = bool(re.search(r'time|stamp|^ts$', c, re.I))
            q = f"""select
                avg((\"{c}\" = 0)::int) filter (where contains(\"{addr}\", ':')) z6,
                avg((\"{c}\" = 0)::int) filter (where not contains(\"{addr}\", ':')) z4,
                median(\"{c}\") filter (where contains(\"{addr}\", ':') and \"{c}\" > 0) m6,
                median(\"{c}\") filter (where not contains(\"{addr}\", ':') and \"{c}\" > 0) m4,
                count(*) filter (where contains(\"{addr}\", ':')) n6,
                count(*) filter (where not contains(\"{addr}\", ':')) n4
                from t where lower(\"{pc}\"::varchar) in {pv} and {twoway}"""
            z6, z4, m6, m4, n6, n4 = con.execute(q).fetchone()
            if not n6 or not n4 or n6 < 20 or n4 < 20:
                continue
            if not timeish and z6 is not None and z4 is not None and z6 >= 0.99 and z4 <= 0.1:
                hits.append(f"{pn} {c}: zero on {z6:.0%} of IPv6 rows, {z4:.0%} of IPv4")
            elif m6 and m4 and m4 > 1e8 and (m6 / m4 >= 100 or m4 / m6 >= 100):
                hits.append(f"{pn} {c}: time-like, median {m6:g} for IPv6, {m4:g} for IPv4")
    # time-like text columns (formatted timestamps): compare the parsed epoch seconds
    for c in txt:
        if c in (addr, pc):
            continue
        ok = share(f"try_strptime(\"{c}\", ['%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%d %H:%M:%S', '%d/%m/%Y %I:%M:%S %p', '%d/%m/%Y %H:%M']) is not null")
        if ok < 0.5:
            continue
        e6, e4 = con.execute(f"""select
            median(epoch(try_strptime(\"{c}\", ['%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%d %H:%M:%S', '%d/%m/%Y %I:%M:%S %p', '%d/%m/%Y %H:%M']))) filter (where contains(\"{addr}\", ':')),
            median(epoch(try_strptime(\"{c}\", ['%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%d %H:%M:%S', '%d/%m/%Y %I:%M:%S %p', '%d/%m/%Y %H:%M']))) filter (where not contains(\"{addr}\", ':'))
            from t""").fetchone()
        if e6 and e4 and abs(e6 - e4) > 365 * 86400:
            hits.append(f"{c}: time-like text, IPv6 median {e6:.3g} s, IPv4 {e4:.3g} s since 1970")
    # per-packet constants (a header size per packet): both families constant, values differ
    pk = [c for c in num if re.search(r'fwd', c, re.I) and re.search(r'pkt|packet', c, re.I)
          and re.search(r'tot|count|^fwd.?pkts$|total fwd packet', c, re.I) and not re.search(r'len|byte|size|rate|/s', c, re.I)]
    if pk:
        fp = pk[0]
        for pn, pv in P.items():
            for c in num:
                if c == fp or not re.search(r'fwd', c, re.I) or not re.search(r'head|hdr', c, re.I):
                    continue
                # v4.1: totals only; a minimum or mean divided by the packet count is no per-packet
                # constant (H+ on CIC-IDS2017: an 8-byte minimum over 88 multicast packets)
                if re.search(r'min|max|mean|avg|std|var', c, re.I):
                    continue
                r = con.execute(f"""select
                    mode(round(\"{c}\" / \"{fp}\", 2)) filter (where contains(\"{addr}\", ':')),
                    mode(round(\"{c}\" / \"{fp}\", 2)) filter (where not contains(\"{addr}\", ':'))
                    from t where \"{fp}\" > 0 and lower(\"{pc}\"::varchar) in {pv}""").fetchone()
                if r[0] is not None and r[1] is not None and r[0] != r[1] and pn == 'udp':
                    hits.append(f"udp {c} per {fp}: {r[0]:g} for IPv6, {r[1]:g} for IPv4 (UDP headers are 8 bytes in both)")
    p0 = con.execute(f"""select avg((\"{pc}\"::varchar = '0')::int) filter (where contains(\"{addr}\", ':')),
        avg((\"{pc}\"::varchar = '0')::int) filter (where not contains(\"{addr}\", ':')) from t""").fetchone()
    if p0[0] and p0[0] >= 0.001:  # protocol 0 is IPv6 hop-by-hop, never a transport protocol
        hits.append(f"protocol 0 on {p0[0]:.1%} of IPv6 rows, {(p0[1] or 0):.1%} of IPv4")
    print(f"{name}: {'fire' if hits else 'clean'} ({len(hits)} columns; address column {addr}, protocol column {pc}, IPv6 share {v6:.2f})")
    for h in hits[:20]:
        print("   ", h)
    return _result(out)


def _result(out):
    head = next((l for l in out if l.startswith(CHECK + ": ")), CHECK + ": n/a (no verdict)")
    verdict = head.split(": ", 1)[1].split(" ", 1)[0]
    if verdict not in ("fire", "clean", "info", "n/a"):  # the verdict is on a line of its own
        verdict = next((l.split("verdict:", 1)[1].split()[0] for l in out if "verdict:" in l), "n/a")
    detail = " | ".join([head.split(": ", 1)[1]] + [l.strip() for l in out if l is not head])
    return [dict(check=CHECK, verdict=verdict, affected=None, total=None, detail=detail)]
