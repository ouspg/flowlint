"""Generic check G2 split_gap: connections split into several rows (D1, D2, E7, E8 as
one extractor-independent check). Run by flowlint.py on the view rawt.

For TCP rows, groups by the 5-tuple (either direction) and measures the gap
between the end of one row and the start of the next. A client reuses a source
port only after minutes, so a row that starts within a second of the previous
row's end on the same 5-tuple is a piece of the same connection. The start-time
unit comes from its magnitude; the duration unit is the largest one (s, ms, us,
ns) that leaves next to no rows overlapping. No flags are used, and columns are
found by their values where possible, by name otherwise. Prints the gap
histogram and a verdict; n/a when start times are whole minutes.
"""

import re


CHECK = "split_gap"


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

    con.execute("create or replace temp view t as select * from rawt")
    cols = [(c, ty) for c, ty, *_ in con.execute("describe t").fetchall()]
    n = con.execute("select count(*) from t").fetchone()[0]
    num_t = r'(BIG|SMALL|TINY|U)?INT|DOUBLE|FLOAT|DECIMAL|HUGEINT'


    def share(expr):
        return con.execute(f"select avg(({expr})::int) from (select * from t limit 20000)").fetchone()[0] or 0


    ipre = r"^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]*:[0-9a-fA-F:.]+$"
    macre = r"^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$"
    addrs = [c for c, ty in cols if ty == 'VARCHAR' and share(f"regexp_matches(\"{c}\"::varchar, '{ipre}')") > 0.9
             and share(f"regexp_matches(\"{c}\"::varchar, '{macre}')") < 0.5]
    named_addrs = [c for c in addrs if re.search(r'ip|addr|_h$|host', c, re.I) and not re.search(r'mac|oui', c, re.I)]
    if len(named_addrs) >= 2:
        addrs = named_addrs
    # v4.2: a port column by its name's last word (transport_protocol or reported_x are not ports)
    ports = [c for c, ty in cols if re.search(r'(^|[_.\s])(src|dst|orig|resp|source|destination|s|d)?[_.\s]?port$|^[sd]port$|_p$', c, re.I)
             and re.match(num_t, ty)]
    pcs = [c for c, ty in cols if re.search(r'^proto|protocol$', c, re.I)]
    if len(addrs) < 2 or len(ports) < 2 or not pcs:
        print(f"{name}: n/a (addresses {addrs}, ports {ports}, protocol {pcs})"); return _result(out)
    sa, da, sp, dp, pc = addrs[0], addrs[1], ports[0], ports[1], pcs[0]

    # start time: numeric epoch in some unit, or text
    tc = [c for c, ty in cols if re.search(r'start|stamp|^ts$|^time$|first_seen', c, re.I)
          and not re.search(r'last|end|src2dst|dst2src', c, re.I)]
    start, whole, div = None, False, None
    fmts = ['%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%d %H:%M:%S', '%d/%m/%Y %I:%M:%S %p', '%d/%m/%Y %H:%M:%S',
            '%m/%d/%Y %H:%M:%S', '%d/%m/%Y %H:%M', '%m/%d/%Y %H:%M']
    for c in tc:
        ty = dict(cols)[c]
        if re.match(num_t, ty) or ty.startswith('TIMESTAMP'):
            if ty.startswith('TIMESTAMP'):
                start = f"epoch_us(\"{c}\")::double / 1e6"
                whole = share(f"epoch_us(\"{c}\") % 1000000 = 0") > 0.999 and n > 1000
            else:
                m = con.execute(f"select median(\"{c}\") from t").fetchone()[0]
                if m is None:  # v4.2: an all-null column is no start time (was a TypeError)
                    continue
                # v4.2: seconds for a median below 0 too (was StopIteration)
                div = next((d for lim, d in ((1e17, 1e9), (1e14, 1e6), (1e11, 1e3)) if m >= lim), 1)
                start = f"\"{c}\"::double / {div}"
                whole = div == 1 and share(f"\"{c}\"::double % 1 = 0") > 0.999 and n > 1000
            break
        # text: the format that parses most rows (day/month order is ambiguous otherwise)
        ok, fm = max((share(f"try_strptime(\"{c}\", '{f}') is not null"), f) for f in fmts)
        if ok > 0.5:
            start = f"epoch_us(try_strptime(\"{c}\", '{fm}'))::double / 1e6"
            whole = '%f' not in fm
            break
    if start is None:
        print(f"{name}: n/a (no start time among {tc})"); return _result(out)
    # v4.2: whole-minute start times put a minute's worth of ordinary reconnections within
    # the tolerance, and v4.1 then took the duration unit that made every overlap vanish
    if share(f"({start}) % 60 = 0") > 0.999 and n > 1000:
        print(f"{name}: n/a (start times in whole minutes: gaps between rows cannot be measured)"); return _result(out)
    tol = float(whole)  # whole-second timestamps: a split can look a second apart

    # end time: an end column, else start + duration in the unit that avoids overlaps
    # v4.2: an end column only when its name is an end time (not last_pkt_len), and only with a
    # numeric start column, whose unit it shares; the duration expression and its name are kept apart.
    ec = [c for c, ty in cols if re.search(r'^last$|^last_?(seen|time|ts|timestamp)$|end.?time|lasttime|timestamplast', c, re.I)
          and not re.search(r'src2dst|dst2src', c, re.I) and re.match(num_t, ty)]
    dc = [c for c, ty in cols if re.search(r'dur', c, re.I) and not re.search(r'src2dst|dst2src', c, re.I)
          and re.match(num_t + r'|INTERVAL', ty)]
    dexpr, dname, named = None, None, None
    if ec and div is not None:  # end - start, in seconds
        dexpr, dname, named = f'"{ec[0]}"::double / {div} - {start}', ec[0], 1
    elif dc:
        dname = dc[0]
        if dict(cols)[dc[0]] == 'INTERVAL':  # v4.2: an INTERVAL does not cast to double
            dexpr, named = f'epoch("{dc[0]}")', 1
        else:
            dexpr = f'"{dc[0]}"::double'
    # v4.1: a row that starts with a SYN is a new attempt (a retry after a rejected one), not a piece
    sync = [c for c, ty in cols if re.search(r'syn', c, re.I) and not re.search(r'fwd|bwd|src2dst|dst2src', c, re.I)
            and re.match(num_t, ty)]
    sync.sort(key=lambda c: bool(re.search(r'orig|resp', c, re.I)))  # v4.2: a flow total before a one-side count
    hist = [c for c, ty in cols if c.lower() == 'history' and ty == 'VARCHAR']
    syn = (f'coalesce("{sync[0]}", 0) > 0' if sync else
           f"regexp_matches(coalesce(\"{hist[0]}\", ''), '^\\^?S')" if hist else 'false')
    # v4.2: '#' between address and port (IPv6 addresses hold ':'); a protocol written as 6.0
    # (a float column) is TCP too; h breaks ties in start time, so that reruns agree.
    con.execute(f"""create or replace temp table k as select {syn} syn,
        least(\"{sa}\"::varchar || '#' || \"{sp}\", \"{da}\"::varchar || '#' || \"{dp}\") a,
        greatest(\"{sa}\"::varchar || '#' || \"{sp}\", \"{da}\"::varchar || '#' || \"{dp}\") b,
        {start} s, {dexpr or 'null'} d, hash(t) h
        from t where try_cast(\"{pc}\" as double) = 6 or lower(\"{pc}\"::varchar) = 'tcp'""")
    def overlap(div, slack=1.0):
        return con.execute(f"""select avg((g < -{slack} - {tol})::int) from (
            select s - lag(s + coalesce(d, 0) / {div}) over (partition by a, b order by s, d, h) g from k) where g is not null""").fetchone()[0] or 0


    # the unit a duration column's name states, else the largest unit that leaves next to no rows overlapping
    print(f"    columns: {sa} {sp} -> {da} {dp}, protocol {pc}, start {start}, duration {dname}")
    if not con.execute("select count(*) from k").fetchone()[0]:  # v4.2: no TCP rows is n/a, not clean
        print(f"{name}: n/a (no TCP rows)"); return _result(out)
    named = named or next((v for pat, v in ((r'_ms$|\(ms\)', 1e3), (r'_us$|\(us\)', 1e6), (r'_ns$', 1e9))
                           if dname and re.search(pat, dname, re.I)), None)
    unit = named or next((div for div in (1, 1e3, 1e6, 1e9) if overlap(div) < 0.01), None)
    ov = overlap(unit) if unit else None
    if unit is None or ov >= 0.01:
        print(f"{name}: n/a (rows on one 5-tuple overlap{f' on {ov:.1%} of repeats with the named unit' if unit else ' whatever the duration unit'})"); return _result(out)
    con.execute(f"""create or replace temp table g as select *, s - lag(s + coalesce(d, 0) / {unit}) over (partition by a, b order by s, d, h) g,
        lag(coalesce(d, 0) / {unit}) over (partition by a, b order by s, d, h) pd from k""")
    h = con.execute(f"""select count(*), count(g),
        count(*) filter (where g between -0.001 - {tol} and 0.01 + {tol} and not syn),
        count(*) filter (where g > 0.01 + {tol} and g <= 0.1 + {tol} and not syn),
        count(*) filter (where g > 0.1 + {tol} and g <= 1 + {tol}),
        count(*) filter (where g > 1 + {tol} and g <= 5 + {tol}),
        count(*) filter (where g > 5 + {tol} and g <= 120),
        count(*) filter (where g > 120)
        from g""").fetchone()
    tcp, rep, g10ms, g100ms, g1s, g5s, g2m, glong = h
    cont = g10ms + g100ms
    # timeout cuts: continuations whose previous row lasted the most common long duration (the flow timeout)
    near = f"g between -0.001 - {tol} and 0.1 + {tol} and not syn"
    nsyn = con.execute(f"select count(*) from g where g between -0.001 - {tol} and 0.1 + {tol} and syn").fetchone()[0]
    print(f"    rows within 0.1 s that start with a SYN (attempts, not pieces; v4.1): {nsyn}, SYN from {sync[0] if sync else hist[0] if hist else 'none'}")
    r = con.execute(f"select round(pd) r from g where {near} and pd >= 10 group by r order by count(*) desc limit 1").fetchone()
    tmo = con.execute(f"select count(*) from g where {near} and pd between {r[0]} * 0.97 and {r[0]} + 1").fetchone()[0] if r else 0
    # splits at the next packet pile up within 10 ms; a reused port spreads out
    spike = tcp and g10ms >= 0.005 * tcp and (tol or g10ms >= 2 * g100ms)
    v = 'fire' if tmo >= 10 or spike else 'clean'
    print(f"{name}: {v} ({cont}/{tcp} TCP rows start within 0.1 s of the previous row's end on their 5-tuple, "
          f"{(cont / tcp if tcp else 0):.1%}; duration unit 1/{unit:g} s{', whole-second start times' if tol else ''})")
    print(f"    timeout cuts {tmo}{f' (previous row lasted ~{r[0]:g} s)' if r and tmo else ''}; "
          f"within 10 ms {g10ms / tcp if tcp else 0:.2%} of TCP rows, {g10ms}/{g100ms} against 10-100 ms")
    small = overlap(unit, 0.001) - ov
    print(f"    rows overlapping the previous row on their 5-tuple by up to 1 s: {small:.1%} of repeats (the same connection written twice?)")
    print(f"    gap to previous row on the 5-tuple: <=10 ms {g10ms}, <=0.1 s {g100ms}, <=1 s {g1s}, <=5 s {g5s}, <=2 min {g2m}, longer {glong}, first row {tcp - rep}")
    return _result(out)


def _result(out):
    head = next((l for l in out if l.startswith(CHECK + ": ")), CHECK + ": n/a (no verdict)")
    verdict = head.split(": ", 1)[1].split(" ", 1)[0]
    if verdict not in ("fire", "clean", "info", "n/a"):  # the verdict is on a line of its own
        verdict = next((l.split("verdict:", 1)[1].split()[0] for l in out if "verdict:" in l), "n/a")
    detail = " | ".join([head.split(": ", 1)[1]] + [l.strip() for l in out if l is not head])
    return [dict(check=CHECK, verdict=verdict, affected=None, total=None, detail=detail)]
