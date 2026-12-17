"""Exploratory: check label_keys.py's classes against Zeek's connections for the same traffic.

    label_keys_zeek.py ROWS.parquet CONN [CONN...] [--res 60] [--offset 10800] [--fold12]

ROWS: label_keys.py --rows output (every row of a mixed key-day with its class). CONN: Zeek
conn.log files. Rows are matched to TCP connections by bmatch.py's rule: the unordered pair of
endpoints, and a start within [conn start - res, conn end + res] after --fold12 and --offset
(CIC-IDS2017: --fold12 --offset 10800 --res 60). Only rows matching one connection count.

Prints, per class and for benign and attack rows: rows assigned, and how many run the way
Zeek's originator does (the CSV's source is the connection's originator) or the other way.
For R it also counts benign rows whose connection carries attack-labelled rows of the CSV too,
and for A, key-days whose connections each carry one label (reuse by separate connections)
against those with a connection that carries two. Aggregates only.
"""
import argparse
import os
import sys

import duckdb

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import zfm_join  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("rows")
ap.add_argument("conn", nargs="+")
ap.add_argument("--res", type=float, default=60)
ap.add_argument("--offset", type=float, default=10800)
ap.add_argument("--fold12", action="store_true")
ap.add_argument("--memory-limit", default="8GB")
a = ap.parse_args()

con = duckdb.connect()
con.execute(f"set TimeZone = 'UTC'; set memory_limit = '{a.memory_limit}'")
con.execute("create table c as " + " union all by name ".join(
    f"""select try_cast(ts as double) cs, try_cast(ts as double) + coalesce(try_cast(duration as double), 0) ce,
               "id.orig_h" || '#' || "id.orig_p" o,
               least("id.orig_h" || '#' || "id.orig_p", "id.resp_h" || '#' || "id.resp_p")
               || '|' || greatest("id.orig_h" || '#' || "id.orig_p", "id.resp_h" || '#' || "id.resp_p") zk
        from {zfm_join.read(p)} where proto = 'tcp'""" for p in a.conn))
con.execute("alter table c add column cid bigint; update c set cid = rowid")
fold = "case when hour(to_timestamp(ts)) between 1 and 7 then 43200 else 0 end" if a.fold12 else "0"
con.execute(f"""create table r as select *, ts + {fold} + {a.offset} lts, src_ip || '#' || src_port s,
    least(src_ip || '#' || src_port, dst_ip || '#' || dst_port) || '|' || greatest(src_ip || '#' || src_port, dst_ip || '#' || dst_port) zk
    from read_parquet('{a.rows}') where proto = 6 and ts is not null""")
con.execute("alter table r add column id bigint; update r set id = rowid")
con.execute(f"""create table m as select r.id, c.cid from r join c on r.zk = c.zk
                and r.lts between c.cs - {a.res} and c.ce + {a.res}""")
con.execute("""create table x as select r.*, c.cid, c.o from r
    join (select id, min(cid) cid from m group by id having count(*) = 1) u using (id) join c using (cid)""")
n = con.execute("select count(*) from r").fetchone()[0]
k = con.execute("select count(*) from x").fetchone()[0]
print(f"TCP rows of mixed key-days {n:,}; assigned to one Zeek connection {k:,} ({k / max(n, 1):.1%})")
print(f"  {'class':5s} {'rows':>7s} {'rows':>10s} {'assigned':>10s} {'as Zeek':>10s} {'reversed':>10s}")
for c, ben, nr, na, fw, rv in con.execute("""
        select r.c, case when r.ben then 'benign' else 'attack' end, count(*),
               count(x.id), count(*) filter (where x.s = x.o), count(*) filter (where x.s <> x.o)
        from r left join x using (id) where not r.app group by all order by 1, 2""").fetchall():
    print(f"  {c:5s} {ben:>7s} {nr:>10,} {na:>10,} {fw:>10,} {rv:>10,}")
both = con.execute("""
    with cl as (select cid, bool_or(not ben) has_att from x group by cid)
    select count(*), count(*) filter (where cl.has_att) from x join cl using (cid)
    where x.c = 'R' and x.ben and not x.app""").fetchone()
print(f"R benign rows assigned {both[0]:,}; on a connection that also has attack-labelled rows {both[1]:,}")
sep = con.execute("""
    with cl as (select c, proto, k, d, cid, count(distinct lab) nl from x where c = 'A' and not app group by all),
    kd as (select k, d, max(nl) mx from cl group by k, d)
    select count(*), count(*) filter (where mx = 1) from kd""").fetchone()
print(f"A key-days with assigned rows {sep[0]:,}; every connection one label (separate connections) {sep[1]:,}")
