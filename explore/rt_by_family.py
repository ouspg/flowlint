"""Exploratory: red-team share by address family, weighted by flows (rows) and by
unique tuples (source, destination, destination port, protocol). Aggregate
counts only; no addresses are printed.

Usage: rt_by_family.py FLOWLINT_DIR SOURCE (--rt-list FILE [--rt-key KEY] [--firru DIR] | --label-col NAME)
"""
import argparse
import sys

import duckdb

ap = argparse.ArgumentParser()
ap.add_argument("flowlint_dir")
ap.add_argument("source")
ap.add_argument("--rt-list", default=None)
ap.add_argument("--label-col", default=None, help="use this column (red team = 1) instead of a list")
ap.add_argument("--rt-key", default=None)
ap.add_argument("--firru", default=None)
a = ap.parse_args()
sys.path.insert(0, a.flowlint_dir)
if a.firru:
    sys.path.insert(0, a.firru)
import flowlint  # noqa: E402

con = duckdb.connect()
con.execute("set enable_progress_bar = false; set memory_limit = '24GB'")
flowlint.build_view(con, [a.source])
if a.label_col:
    fsql = con.execute("select sql from duckdb_views() where view_name = 'f'").fetchone()[0]
    body = fsql[fsql.lower().index(" as select ") + 4:].rstrip().rstrip(";")
    i = body.lower().rindex("from raw")
    body = body[:i] + f', trim("{a.label_col}"::varchar) = \'1\' as red from raw r0' + body[i + 8:]
    con.execute(f"create table t as select src_ip, dst_ip, dst_port, proto, v6, red from ({body}) where src_ip is not null")
else:
    from firru.iptrees import ip_in_trees, load_trees
    con.execute("create table t0 as select src_ip, dst_ip, dst_port, proto, v6 from f where src_ip is not null")
    pyt4, pyt6 = load_trees(a.rt_list, key=a.rt_key)
    ips = [r[0] for r in con.execute("select distinct src_ip from t0 union select distinct dst_ip from t0").fetchall()]
    con.execute("create table rt (ip varchar, rt boolean)")
    con.executemany("insert into rt values (?, ?)", [(ip, ip_in_trees(ip.strip(), pyt4, pyt6)) for ip in ips])
    con.execute("""create table t as select t0.*, coalesce(s.rt, false) or coalesce(d.rt, false) red
                   from t0 left join rt s on s.ip = t0.src_ip left join rt d on d.ip = t0.dst_ip""")
for v6, n, k, u, uk in con.execute("""
    select v6, sum(c), sum(c) filter (where red), count(*), count(*) filter (where red)
    from (select v6, src_ip, dst_ip, dst_port, proto, bool_or(red) red, count(*) c from t group by all)
    group by 1 order by 1""").fetchall():
    print(f"{'IPv6' if v6 else 'IPv4'}: flows {n:,} red {100 * k / n:.2f}%; unique tuples {u:,} red {100 * uk / u:.2f}%")
