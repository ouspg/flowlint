"""Generic check G3 ecn_order (v4): swapped or miscounted ECN flag columns. Run by flowlint.py
on the view rawt.

In a TCP connection that is only a handshake (every packet a SYN or SYN-ACK),
each CWR comes with an ECE: an ECN-setup SYN carries both, an ECN-setup SYN-ACK
carries ECE alone. So on those rows the CWR count cannot exceed the ECE count.
Rows with any other packet are left out, since a sender sets CWR later in a
connection without a matching ECE in the same direction, and mid-stream starts
and role flips break the pairing (197 such rows in a correct extractor's MAWI
output). The columns are found by name: flow totals where the extractor has
them, otherwise the sum of the two directions. Prints the columns, the count of
handshake-only rows with an ECN flag, the violations and a verdict: fire when at
least 10% of those rows (and at least 5) violate the rule; info when fewer do,
a deviation worth a look (a crafted packet, say), not an extractor fault.
"""

import re


CHECK = "ecn_order"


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
    cols = [c for (c, *_) in con.execute("describe t").fetchall()]


    def squash(c):
        return re.sub(r"[\s_./]", "", c.lower())


    def alternatives(pattern):
        """PATTERN split at its top-level |."""
        parts, depth, start = [], 0, 0
        for i, ch in enumerate(pattern):
            depth += {"(": 1, ")": -1}.get(ch, 0)
            if ch == "|" and depth == 0:
                parts.append(pattern[start:i]); start = i + 1
        return parts + [pattern[start:]]


    def find(flow, pair):
        """A flow-total column matching FLOW, else the sum of the two directional columns matching PAIR.
        PAIR's alternatives are tried in turn, so a view with two namings (Flow::Meter's fm.* and
        their zeek-flowmeter names) still yields one pair."""
        for c in cols:
            if re.fullmatch(flow, squash(c)):
                return f'try_cast("{c}" as double)', [c]
        for alt in alternatives(pair):
            d = [c for c in cols if re.fullmatch(alt, squash(c))]
            if len(d) == 2:
                # v4.2: a direction with no value is 0, so that a one-way row is not dropped
                return f'(coalesce(try_cast("{d[0]}" as double), 0) + coalesce(try_cast("{d[1]}" as double), 0))', d
        return None, [c for c in cols if re.fullmatch(pair, squash(c))]


    cwr, cc = find(r"(flow)?(cwr|cwe)(flag)?(count|counts|cnt)|bidirectionalcwrpackets",
                   r"fm(orig|resp)cwr|(fwd|bwd)cwr(flag)?(count|counts|cnt)")
    ece, ec = find(r"(flow)?ece(flag)?(count|counts|cnt)|bidirectionalecepackets",
                   r"fm(orig|resp)ece|(fwd|bwd)ece(flag)?(count|counts|cnt)")
    syn, sc = find(r"(flow)?syn(flag)?(count|counts|cnt)|bidirectionalsynpackets",
                   r"fm(orig|resp)syn|(fwd|bwd)syn(flag)?(count|counts|cnt)")
    pk, pc = find(r"bidirectionalpackets",
                  r"fm(orig|resp)pkts|(tot|total)?(fwd|bwd|backward)(pkts|packets?)(tot|cnt|count)?|(fwd|bwd)pktcnt")
    if not all((cwr, ece, syn, pk)):
        print(f"{name}: n/a (columns cwr {cc} ece {ec} syn {sc} pkts {pc})"); return _result(out)
    print(f"{name}: cwr {cc}, ece {ec}, syn {sc}, pkts {pc}")
    tcp = ""
    pcol = next((c for c in cols if squash(c) in ("protocol", "proto", "ipprot")), None)
    if pcol:
        # v4.2: as double, so that 6.0 (a float column) is TCP too
        tcp = f"""where coalesce(try_cast("{pcol}" as double) = 6, lower("{pcol}"::varchar) = 'tcp')"""
    n, hs, ecn, bad = con.execute(f"""select count(*), count(*) filter (where {syn} = {pk} and {pk} > 0),
        count(*) filter (where {syn} = {pk} and {pk} > 0 and {cwr} + {ece} > 0 and {cwr} >= 0 and {ece} >= 0),  -- v4.2: placeholders out
        count(*) filter (where {syn} = {pk} and {pk} > 0 and {cwr} > {ece} and {cwr} >= 0 and {ece} >= 0) from t {tcp}""").fetchone()
    # v4.2: a negative placeholder (ECE -1) is no violation: it was counted in bad but not in ecn
    print(f"  {n} {'TCP ' if tcp else ''}rows, {hs} handshake-only, {ecn} of them with ECN flags, {bad} with CWR > ECE")
    if bad:
        print("  examples (syn, pkts, cwr, ece):", con.execute(f"""select {syn}, {pk}, {cwr}, {ece} from t {tcp}
            {'and' if tcp else 'where'} {syn} = {pk} and {pk} > 0 and {cwr} > {ece} and {cwr} >= 0 and {ece} >= 0 limit 3""").fetchall())
    # A swap shows on a large share of the rows (zeek-flowmeter 047f297: 97 of 247 on the
    # MAWI slice); a crafted packet (a SYN with CWR and URG but no ECE, as scanners send)
    # shows on a handful, as one row of 441,174 in Liu et al.'s CSE-CIC-IDS2018.
    # Below the threshold, any violation is a deviation worth a look (info), not a fault.
    verdict = ("n/a" if ecn == 0 else "fire" if bad >= max(5, 0.1 * ecn)
               else "info" if bad else "clean")
    print(f"  verdict: {verdict}")
    return _result(out)


def _result(out):
    head = next((l for l in out if l.startswith(CHECK + ": ")), CHECK + ": n/a (no verdict)")
    verdict = head.split(": ", 1)[1].split(" ", 1)[0]
    if verdict not in ("fire", "clean", "info", "n/a"):  # the verdict is on a line of its own
        verdict = next((l.split("verdict:", 1)[1].split()[0] for l in out if "verdict:" in l), "n/a")
    detail = " | ".join([head.split(": ", 1)[1]] + [l.strip() for l in out if l is not head])
    return [dict(check=CHECK, verdict=verdict, affected=None, total=None, detail=detail)]
