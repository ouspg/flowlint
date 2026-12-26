#!/usr/bin/env python3
"""flowdiff: compare two flow extractions of the same traffic, row by row.

    flowdiff.py A B [--offset auto|SECONDS] [--tol 0.001] [--features] [--examples 5] [--dump OUT.parquet]

A and B are flow files (or globs) in any format flowlint.py reads: a CICFlowMeter
lineage CSV, NTLFlowLyzer, zeek-flowmeter, or a Zeek conn.log. Typical use: a released
dataset against a re-extraction from its pcap, or an extractor against Zeek.

A row of A matches a row of B when both are the same transport protocol on the same
pair of (address, port) endpoints, in either direction, and start within --tol seconds
(after shifting A's start times by --offset). Each row is matched at most once,
to the nearest start. Every row then falls in one class:

  matched, same packets    the same flow in both
  matched, A/B more        the same start; one side counted more packets (per direction)
  inside a row of the other  an unmatched row whose time span lies within a row of the
                           other file on its endpoints: a piece of a flow the other kept whole
  endpoints elsewhere      unmatched; the other file has rows on these endpoints at other times
  no row on the endpoints  unmatched; the other file has nothing on these endpoints

The start-time offset is the time zone difference when one file was written in local
time (CICFlowMeter-lineage CSVs often are). With --offset auto (the default) it is the
whole quarter hour, within +-14 h, that matches the most rows on a sample.

--features also compares values on matched rows: flowlint's normalised columns, and the
numeric columns both files name alike, per direction in B's orientation.

Start times must be sub-second: with whole seconds or minutes (CIC-IDS2017 as released) the
nearest start is ambiguous on busy endpoints; bmatch.py handles that case against Zeek.

Explaining every row that is not "matched, same packets" is the point: each class
names a different extraction difference (a timeout, a split rule, packets one side
did not read, traffic one side filtered out).
"""
import argparse
import pathlib
import sys

import duckdb

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import flowlint  # noqa: E402

# Zeek conn.log counts packets as orig_pkts / resp_pkts; flowlint's checks do not need them,
# so its own mapping leaves them out. Here only.
flowlint.COLUMNS["fwd_pkts"] = flowlint.COLUMNS["fwd_pkts"] + ["orig_pkts"]
flowlint.COLUMNS["bwd_pkts"] = flowlint.COLUMNS["bwd_pkts"] + ["resp_pkts"]


# Concepts flowlint normalises across extractors, compared with --features; a pair is
# (forward, backward) and swaps when the two files saw the flow's first packet differently.
CONCEPTS = [("duration_us",), ("fwd_pkts", "bwd_pkts"), ("fwd_hdr_len", "bwd_hdr_len"),
            ("fwd_init_win", "bwd_init_win"), ("syn",), ("fin",), ("rst",), ("psh",), ("cwr",),
            ("pkt_len_max",), ("pkt_len_min",), ("flow_iat_mean",), ("flow_iat_max",), ("flow_iat_min",),
            ("flow_bytes_s",), ("flow_pkts_s",), ("idle_min",), ("active_max",)]


def load(con, name, sources):
    """Table `name`: one row per flow with endpoints, start (s), end (s), packets per direction;
    `name`_n: flowlint's normalised columns; `name`_r: the file's own columns, typed."""
    flowlint.build_view(con, sources)
    # f (normalised, read as text) and rawt (typed) scan the same files in the same order
    con.execute(f"create or replace table {name}_all as select row_number() over () id, f nf, r.* from f positional join rawt r")
    con.execute(f"create or replace table {name}_n as select id, unnest(nf) from {name}_all")
    con.execute(f"create or replace table {name}_r as select * exclude (nf) from {name}_all")
    con.execute(f"drop table {name}_all")
    con.execute(f"""create or replace table {name} as
        select id, src_ip, src_port, dst_ip, dst_port, proto,
               ts s, ts + coalesce(duration_us, 0) / 1e6 e, fwd_pkts fp, bwd_pkts bp,
               least(src_ip || '#' || src_port, dst_ip || '#' || dst_port) ka,
               greatest(src_ip || '#' || src_port, dst_ip || '#' || dst_port) kb
        from {name}_n where ts is not null and src_ip is not null""")
    return con.execute(f"select count(*), count(fp) from {name}").fetchone()


SWAPS = [("fwd", "bwd"), ("orig", "resp"), ("forward", "backward"), ("src2dst", "dst2src"), ("Fwd", "Bwd"),
         ("FWD", "BWD"), ("Forward", "Backward")]


def counterpart(col, names):
    """The other direction's column of a per-direction column (fwd_x <-> bwd_x), if the file has it."""
    for a, b in SWAPS:
        for x, y in ((a, b), (b, a)):
            if x in col and col.replace(x, y, 1) in names:
                return col.replace(x, y, 1)
    return None


def features(con, examples):
    """Compare values on matched rows: flowlint's concepts, and columns both files name alike."""
    num = r"^(BIG|SMALL|TINY|U)?INT|DOUBLE|FLOAT|DECIMAL|HUGEINT"
    import re
    ta = {c: t for c, t, *_ in con.execute("describe a_r").fetchall()}
    tb = {c: t for c, t, *_ in con.execute("describe b_r").fetchall()}
    skip = re.compile(r"(^|[_.\s])(ip|addr|port|_h|_p|ts|timestamp|time|uid|id|flow_?id|label|proto(col)?)$", re.I)
    jobs = []  # (name, A expression in B's orientation, B expression)
    for c in CONCEPTS:
        if len(c) == 2:
            f, b = c
            jobs.append((f, f"case when same_dir then an.{f} else an.{b} end", f"bn.{f}"))
            jobs.append((b, f"case when same_dir then an.{b} else an.{f} end", f"bn.{b}"))
        else:
            jobs.append((c[0], f"an.{c[0]}", f"bn.{c[0]}"))
    shared = [c for c in ta if c in tb and c != "id" and re.match(num, ta[c]) and re.match(num, tb[c]) and not skip.search(c)]
    for c in shared:
        o = counterpart(c, ta)
        ea = f'case when same_dir then ar."{c}" else ar."{o}" end' if o else f'ar."{c}"'
        jobs.append((f'"{c}"', ea, f'br."{c}"'))
    con.execute("""create or replace temp table fx as select m.*, a.src_ip, a.src_port, a.dst_ip, a.dst_port, b.s
        from m join a on a.id = m.ia join b on b.id = m.ib""")
    rows = []
    for name, ea, eb in jobs:
        q = f"""with v as (select ({ea})::double x, ({eb})::double y, fx.src_ip, fx.src_port, fx.dst_ip, fx.dst_port, fx.s
                  from fx join a_n an on an.id = ia join b_n bn on bn.id = ib
                  join a_r ar on ar.id = ia join b_r br on br.id = ib)
            select count(*) filter (where x is not null and y is not null) n,
                   count(*) filter (where e) eq,
                   count(*) filter (where e or abs(x - y) <= 0.01 * greatest(abs(x), abs(y), 1)) close,
                   median(y / x) filter (where not e and isfinite(x) and isfinite(y) and x <> 0 and y <> 0) ratio,
                   arg_max(src_ip || ':' || src_port || ' > ' || dst_ip || ':' || dst_port || ' at ' || round(s, 6)
                           || ': A ' || x || ', B ' || y,
                           case when isfinite(x) and isfinite(y) then abs(x - y) else 1e308 end)
                     filter (where x is not null and y is not null and not e) worst
            from (select *, x = y or (isnan(x) and isnan(y))
                            or (isfinite(x) and isfinite(y) and abs(x - y) <= 1e-6 * greatest(abs(x), abs(y), 1)) e from v)"""
        n, eq, close, ratio, worst = con.execute(q).fetchone()
        if n:
            rows.append((eq / n, name.strip('"'), n, eq, close, ratio, worst))
    rows.sort()
    same = [r for r in rows if r[3] == r[2]]
    print(f"\nvalues on matched rows: {len(rows)} columns compared, {len(same)} equal on every row"
          " (equal: within 1e-6 relative; close: within 1%; ratio: median B/A where they differ)")
    for frac, name, n, eq, close, ratio, worst in rows:
        if eq == n:
            continue
        hint = f", ratio {ratio:.6g}" if ratio is not None else ""
        print(f"  {name}: equal {eq / n:.2%}, close {close / n:.2%} of {n}{hint}")
        if examples:
            print(f"      largest difference {worst}")
    if same:
        print("  equal everywhere: " + ", ".join(r[1] for r in same))


def best_offset(con, tol):
    """The quarter-hour shift of A's start times that matches the most rows of B (sampled)."""
    con.execute("create or replace temp table sa as select * from a using sample 5000 rows (reservoir, 42)")
    rows = con.execute(f"""
        with o as (select range * 900 off from range(-56, 57)),
        m as (select o.off, count(distinct sa.id) n from o, sa join b
                on sa.ka = b.ka and sa.kb = b.kb and sa.proto is not distinct from b.proto
               and abs(sa.s + o.off - b.s) <= {tol}
              group by o.off)
        select off, n from m order by n desc limit 2""").fetchall()
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("a", help="flow file or glob (e.g. the released CSV)")
    ap.add_argument("b", help="flow file or glob (e.g. a re-extraction, or a Zeek conn.log)")
    ap.add_argument("--offset", default="auto", help="seconds added to A's start times, or auto")
    ap.add_argument("--tol", type=float, default=0.001, help="start-time tolerance in seconds")
    ap.add_argument("--examples", type=int, default=5)
    ap.add_argument("--dump", help="write every row with its class to this parquet file")
    ap.add_argument("--features", action="store_true",
                    help="also compare values on matched rows: flowlint's normalised columns and columns named alike in both")
    args = ap.parse_args()

    con = duckdb.connect()
    con.execute(f"set memory_limit = '{flowlint.os.environ.get('FLOWLINT_MEMORY', '8GB')}'")
    na, pa = load(con, "a", [args.a])
    nb, pb = load(con, "b", [args.b])
    print(f"A: {na} rows ({args.a}){'' if pa else ', no packet counts'}")
    print(f"B: {nb} rows ({args.b}){'' if pb else ', no packet counts'}")
    if not na or not nb:
        print("nothing to compare"); return

    if args.offset == "auto":
        best = best_offset(con, args.tol)
        if not best:
            print("no row of A matches B at any quarter-hour offset: not the same traffic?"); return
        off = best[0][0]
        runner = f"; next best {best[1][0] / 3600:+g} h with {best[1][1]}" if len(best) > 1 else ""
        print(f"offset: {off / 3600:+g} h added to A's start times ({best[0][1]} of 5000 sampled rows match{runner});"
              f" if B's times are UTC, A's clock was UTC{-off / 3600:+g} h")
    else:
        off = float(args.offset)
        print(f"offset: {off:+g} s added to A's start times")
    con.execute(f"update a set s = s + {off}, e = e + {off}")

    # candidate pairs, then each row's nearest partner, kept when the choice is mutual
    con.execute(f"""create or replace table c as
        select a.id ia, b.id ib, abs(a.s - b.s) dt, (a.src_ip = b.src_ip and a.src_port = b.src_port) same_dir
        from a join b on a.ka = b.ka and a.kb = b.kb and a.proto is not distinct from b.proto and abs(a.s - b.s) <= {args.tol}""")
    # Rounds: pairs that are each other's nearest are kept and leave the pool, until none is
    # left. Rows that start together on the same endpoints (a burst of one-packet flows)
    # then pair off one by one instead of all reaching for the same partner.
    con.execute("create or replace table m (ia bigint, ib bigint, same_dir boolean)")
    while True:
        n = con.execute("""insert into m
            with p as (select * from c where ia not in (select ia from m) and ib not in (select ib from m)),
            r as (select *, row_number() over (partition by ia order by dt, not same_dir, ib) ra,
                            row_number() over (partition by ib order by dt, not same_dir, ia) rb from p)
            select ia, ib, same_dir from r where ra = 1 and rb = 1""").fetchone()[0]
        if not n:
            break

    # packets per direction of A's row, in B's orientation
    con.execute("""create or replace table mm as
        select m.*, a.fp afp, a.bp abp, b.fp bfp, b.bp bbp,
               case when same_dir then a.fp else a.bp end afo, case when same_dir then a.bp else a.fp end abo
        from m join a on a.id = m.ia join b on b.id = m.ib""")

    def unmatched(x, y, key):
        return f"""select {x}.*, case
            when exists (select 1 from {y} where {y}.ka = {x}.ka and {y}.kb = {x}.kb and {y}.proto is not distinct from {x}.proto
                         and {y}.s <= {x}.s + {args.tol} and {y}.e >= {x}.e - {args.tol}) then 'inside a row of the other'
            when exists (select 1 from {y} where {y}.ka = {x}.ka and {y}.kb = {x}.kb and {y}.proto is not distinct from {x}.proto) then 'endpoints elsewhere'
            else 'no row on the endpoints' end cls
            from {x} where id not in (select {key} from m)"""
    con.execute(f"create or replace table ua as {unmatched('a', 'b', 'ia')}")
    con.execute(f"create or replace table ub as {unmatched('b', 'a', 'ib')}")

    nm = con.execute("select count(*) from mm").fetchone()[0]
    same, amore, bmore, mixed, nopk = con.execute("""select
        count(*) filter (where afo = bfp and abo = bbp),
        count(*) filter (where afo + abo > bfp + bbp),
        count(*) filter (where afo + abo < bfp + bbp),
        count(*) filter (where afo + abo = bfp + bbp and (afo <> bfp or abo <> bbp)),
        count(*) filter (where afo is null or bfp is null) from mm""").fetchone()
    print(f"\nmatched: {nm} rows")
    print(f"  same packets: {same}")
    print(f"  A more packets: {amore}   B more packets: {bmore}   same total, split differently by direction: {mixed}"
          + (f"   no packet counts: {nopk}" if nopk else ""))
    if amore + bmore:
        for lab, cond in (("A more", "afo + abo > bfp + bbp"), ("B more", "afo + abo < bfp + bbp")):
            r = con.execute(f"""select count(*) filter (where afo <> bfp and abo = bbp),
                count(*) filter (where afo = bfp and abo <> bbp), count(*) filter (where afo <> bfp and abo <> bbp),
                list(d order by n desc, d) from (select *, (afo + abo) - (bfp + bbp) d, count(*) over (partition by (afo + abo) - (bfp + bbp)) n
                from mm where {cond})""").fetchone()
            if any(r[:3]):
                print(f"    {lab}: forward only {r[0]}, backward only {r[1]}, both {r[2]} (forward = B's first packet's direction);"
                      f" most common differences {sorted(set(r[3]), key=r[3].index)}")

    for lab, t, other in (("A", "ua", "B"), ("B", "ub", "A")):
        rows = con.execute(f"select cls, count(*) from {t} group by 1 order by 2 desc").fetchall()
        tot = sum(n for _, n in rows)
        print(f"\nunmatched rows of {lab}: {tot}" + "".join(f"\n  {c}: {n}" for c, n in rows))
        if tot:
            # what the unmatched rows are: protocol and the lower port (usually the service)
            top = con.execute(f"""select proto, least(src_port, dst_port) p, count(*) n from {t}
                group by all order by n desc limit 6""").fetchall()
            print("  by protocol/lower port: " + ", ".join(f"{pr}/{po}: {n}" for pr, po, n in top))
        if tot and args.examples:
            ex = con.execute(f"""select cls, src_ip, src_port, dst_ip, dst_port, proto, s, round(e - s, 6), fp, bp
                from {t} qualify row_number() over (partition by cls order by s) <= {args.examples} order by cls, s""").fetchall()
            for r in ex:
                print(f"    [{r[0]}] {r[1]}:{r[2]} > {r[3]}:{r[4]} proto {r[5]} start {r[6]:.6f} dur {r[7]} pkts {r[8]}/{r[9]}")
    if amore + bmore + mixed and args.examples:
        print("\nmatched rows with different packet counts (A fwd/bwd in B's orientation vs B):")
        for r in con.execute(f"""select a.src_ip, a.src_port, a.dst_ip, a.dst_port, a.proto, b.s, afo, abo, bfp, bbp,
                round(a.e - a.s, 6), round(b.e - b.s, 6) from mm join a on a.id = ia join b on b.id = ib
                where not (afo = bfp and abo = bbp) order by b.s limit {args.examples}""").fetchall():
            print(f"    {r[0]}:{r[1]} > {r[2]}:{r[3]} proto {r[4]} start {r[5]:.6f}: A {r[6]}/{r[7]} dur {r[10]}, B {r[8]}/{r[9]} dur {r[11]}")

    if args.features:
        features(con, args.examples)

    if args.dump:
        con.execute(f"""copy (
            select 'matched' side, case when afo = bfp and abo = bbp then 'same packets'
                   when afo + abo > bfp + bbp then 'A more' when afo + abo < bfp + bbp then 'B more' else 'split by direction' end cls,
                   a.src_ip, a.src_port, a.dst_ip, a.dst_port, a.proto, a.s a_start, a.e a_end, b.s b_start, b.e b_end,
                   afo a_fwd, abo a_bwd, bfp b_fwd, bbp b_bwd
            from mm join a on a.id = ia join b on b.id = ib
            union all by name select 'A only' side, cls, src_ip, src_port, dst_ip, dst_port, proto, s a_start, e a_end, fp a_fwd, bp a_bwd from ua
            union all by name select 'B only' side, cls, src_ip, src_port, dst_ip, dst_port, proto, s b_start, e b_end, fp b_fwd, bp b_bwd from ub
            ) to '{args.dump}' (format parquet)""")
        print(f"\nevery row with its class: {args.dump}")


if __name__ == "__main__":
    main()
