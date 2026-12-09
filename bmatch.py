"""Registration 5, part B: score a row flag against Zeek's connections for the same traffic.

    bmatch.py FLAGS.parquet CONN [CONN...] [--flag appendix_5s] [--res 60] [--offset 10800]
              [--fold12] [--cap 120] [--sweep]

FLAGS.parquet: rows and flags from l2flags.py --dump. CONN: Zeek conn.log files
(TSV or JSON) or a conn parquet.

The CSV's start time ts is the wall clock read as UTC. --fold12 maps a 12-hour
clock without AM/PM to 24 hours by the capture window (hours 1-7 are p.m.);
--offset adds the zone offset in seconds (CIC-IDS2017: ADT, UTC-3, so 10800);
--res is the CSV's time resolution in seconds (60 where it keeps minutes).

Rule. A TCP row matches a TCP connection on the unordered pair of (address, port)
endpoints when its start lies in [conn start - res, conn end + res]. A row that
matches one connection is assigned to it; one that matches several is ambiguous;
one that matches none is unmatched. Ambiguous and unmatched rows are counted and
left out. For each connection with n assigned rows, n - 1 of them are split-off
pieces; with f of its rows flagged, min(f, n - 1) are true positives, the excess
false positives, the shortfall false negatives. This needs no order among rows
that share a minute. A connection takes the label most of its rows carry
(ties: the alphabetically first non-BENIGN label). Primary scope: connections
shorter than the flow timeout less 2 s (--cap), where no piece can come from a
timeout cut; all connections are reported too.

--sweep (development only) reports the match rate for whole-hour offsets
from -12 h to +12 h.
"""
import argparse

import duckdb

ap = argparse.ArgumentParser()
ap.add_argument("flags")
ap.add_argument("conn", nargs="+")
ap.add_argument("--flag", default="appendix_5s")
ap.add_argument("--res", type=float, default=60)
ap.add_argument("--offset", type=float, default=10800)
ap.add_argument("--fold12", action="store_true")
ap.add_argument("--cap", type=float, default=120)
ap.add_argument("--sweep", action="store_true")
ap.add_argument("--memory-limit", default="16GB")
a = ap.parse_args()

con = duckdb.connect()
con.execute(f"set TimeZone = 'UTC'; set memory_limit = '{a.memory_limit}'")


def reader(path):
    if path.endswith(".parquet"):
        return f"read_parquet('{path}')"
    with open(path) as fh:
        first = fh.readline()
    if first.lstrip().startswith("{"):
        return f"read_json_auto('{path}', sample_size = -1)"
    with open(path) as fh:
        names = next(l for l in fh if l.startswith("#fields")).rstrip("\n").split("\t")[1:]
    cols = "{" + ", ".join(f"'{n}': 'VARCHAR'" for n in names) + "}"
    return (f"read_csv('{path}', delim = '\t', header = false, comment = '#', "
            f"nullstr = ['-', '(empty)'], columns = {cols})")


con.execute("create table c as " + " union all by name ".join(
    f"""select try_cast(ts as double) cs, try_cast(ts as double) + coalesce(try_cast(duration as double), 0) ce,
               coalesce(try_cast(duration as double), 0) cdur,
               least("id.orig_h" || '#' || "id.orig_p", "id.resp_h" || '#' || "id.resp_p")
               || '|' || greatest("id.orig_h" || '#' || "id.orig_p", "id.resp_h" || '#' || "id.resp_p") k
        from {reader(p)} where proto = 'tcp'""" for p in a.conn))
con.execute("alter table c add column cid bigint; update c set cid = rowid")
fold = "case when hour(to_timestamp(ts)) between 1 and 7 then 43200 else 0 end" if a.fold12 else "0"
con.execute(f"""create table r as select label, {a.flag} fl, ts + {fold} lts,
    least(src_ip || '#' || src_port, dst_ip || '#' || dst_port) || '|' || greatest(src_ip || '#' || src_port, dst_ip || '#' || dst_port) k
    from read_parquet('{a.flags}') where proto = 6 and src_ip is not null and ts is not null""")
con.execute("alter table r add column id bigint; update r set id = rowid")
n_rows, n_conn = con.execute("select (select count(*) from r), (select count(*) from c)").fetchone()
print(f"CSV TCP rows {n_rows}, Zeek TCP connections {n_conn}; flag {a.flag}, res {a.res:g} s, "
      f"offset {a.offset:g} s, fold12 {a.fold12}")


def match(offset):
    con.execute(f"""create or replace table m as select r.id, c.cid from r join c on r.k = c.k
                    and r.lts + {offset} between c.cs - {a.res} and c.ce + {a.res}""")
    con.execute("""create or replace table a as select r.*, x.cid, coalesce(x.nc, 0) nc from r
                   left join (select id, min(cid) cid, count(*) nc from m group by id) x using (id)""")
    return con.execute("select count(*) filter (where nc = 1), count(*) filter (where nc > 1), count(*) filter (where nc = 0) from a").fetchone()


if a.sweep:
    print("offset sweep (assigned, ambiguous, unmatched):")
    for h in range(-12, 13):
        print(f"  {h:+3d} h", match(h * 3600))
one, amb, none = match(a.offset)
print(f"assigned {one} ({one / n_rows:.2%}), ambiguous {amb} ({amb / n_rows:.2%}), unmatched {none} ({none / n_rows:.2%})")
print("  by label (assigned / ambiguous / unmatched / rows):")
for l, x, y, z, t in con.execute("""select label, count(*) filter (where nc = 1), count(*) filter (where nc > 1),
        count(*) filter (where nc = 0), count(*) from a group by 1 order by 5 desc""").fetchall():
    print(f"    {l:30s} {x:9d} {y:9d} {z:9d} {t:9d}")
print(f"  flagged rows: assigned {con.execute('select count(*) filter (where fl and nc = 1) from a').fetchone()[0]}, "
      f"ambiguous {con.execute('select count(*) filter (where fl and nc > 1) from a').fetchone()[0]}, "
      f"unmatched {con.execute('select count(*) filter (where fl and nc = 0) from a').fetchone()[0]}")

con.execute("""create table pc as select cid, count(*) n, count(*) filter (where fl) f,
    coalesce(arg_max(label, cnt), 'none') label from
      (select cid, label, fl, count(*) over (partition by cid, label)
              -- v4.2: tie bonus under 1: any non-BENIGN label, more for the alphabetically earlier (the whole
              -- label, not its first character: CIC-IDS2017 has four 'DoS ...' labels)
              + case when label <> 'BENIGN' then 0.5 / (1 + dense_rank() over (order by label)) else 0 end cnt
       from a where nc = 1)
    group by cid""")
con.execute("create table s as select pc.*, c.cdur from pc join c using (cid)")
for scope, cond in ((f"connections shorter than {a.cap - 2:g} s (primary)", f"cdur < {a.cap - 2}"), ("all connections", "true")):
    print(f"\n== {scope}")
    print(f"    {'label':30s} {'conns':>8s} {'split':>8s} {'pieces':>8s} {'flagged':>8s} {'TP':>8s} {'FP':>8s} {'FN':>8s} {'prec':>7s} {'recall':>7s}")
    for l, k, sp, e, f, tp, fp, fn in con.execute(f"""select coalesce(label, '(total)'), count(*), count(*) filter (where n > 1),
            sum(n - 1), sum(f), sum(least(f, n - 1)), sum(greatest(0, f - (n - 1))), sum(greatest(0, (n - 1) - f))
            from s where {cond} group by rollup(label) order by label is null, count(*) desc""").fetchall():
        p = f"{tp / (tp + fp):.3f}" if tp + fp else "-"
        rc = f"{tp / (tp + fn):.3f}" if tp + fn else "-"
        print(f"    {l:30s} {k:8d} {sp:8d} {e:8d} {f:8d} {tp:8d} {fp:8d} {fn:8d} {p:>7s} {rc:>7s}")
