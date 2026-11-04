"""Exploratory: red-team share of rows by address family (aggregate counts only;
no addresses are printed).

Usage: rt_by_family.py FLOWLINT_DIR SOURCE --rt-list FILE [--rt-key KEY] [--firru DIR]
"""
import argparse
import sys

import duckdb

ap = argparse.ArgumentParser()
ap.add_argument("flowlint_dir")
ap.add_argument("source")
ap.add_argument("--rt-list", required=True)
ap.add_argument("--rt-key", default=None)
ap.add_argument("--firru", default=None)
a = ap.parse_args()
sys.path.insert(0, a.flowlint_dir)
if a.firru:
    sys.path.insert(0, a.firru)
import flowlint  # noqa: E402
from firru.iptrees import ip_in_trees, load_trees  # noqa: E402

con = duckdb.connect()
con.execute("set enable_progress_bar = false; set memory_limit = '24GB'")
flowlint.build_view(con, [a.source])
con.execute("create table t as select src_ip, dst_ip, v6 from f where src_ip is not null")
pyt4, pyt6 = load_trees(a.rt_list, key=a.rt_key)
ips = [r[0] for r in con.execute("select distinct src_ip from t union select distinct dst_ip from t").fetchall()]
con.execute("create table rt (ip varchar, rt boolean)")
con.executemany("insert into rt values (?, ?)", [(ip, ip_in_trees(ip.strip(), pyt4, pyt6)) for ip in ips])
for v6, n, k, hosts in con.execute("""
    select t.v6, count(*), count(*) filter (where coalesce(s.rt, false) or coalesce(d.rt, false)),
           (select count(*) from rt where rt and (ip like '%:%') = t.v6)
    from t left join rt s on s.ip = t.src_ip left join rt d on d.ip = t.dst_ip
    group by 1 order by 1""").fetchall():
    print(f"{'IPv6' if v6 else 'IPv4'}: rows {n:,}, red team {100 * k / n:.2f}%, red-team addresses seen {hosts:,}")
