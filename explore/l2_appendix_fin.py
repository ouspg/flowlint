"""Exploratory (after the registered K1 miss, osf.io/qtynj): which version of the
appendix flag reproduces Engelen et al.'s Table I on CIC-IDS2017 as released?

  A  as registered: <= 4 packets, no SYN, on a TCP 5-tuple already seen
  B  A, and the earlier row on the 5-tuple has a FIN
  C  B, and this row starts within 5 s of the end of that earlier row
  D  A, and this row starts within 5 s of the end of the earlier row (no FIN)

Usage: l2_appendix_fin.py FLOWLINT_DIR SOURCE [--encoding ENC]
"""
import argparse
import sys

import duckdb

ap = argparse.ArgumentParser()
ap.add_argument("flowlint_dir")
ap.add_argument("source")
ap.add_argument("--encoding", default=None)
a = ap.parse_args()
sys.path.insert(0, a.flowlint_dir)
import flowlint  # noqa: E402

con = duckdb.connect()
con.execute("set TimeZone = 'UTC'; set memory_limit = '8GB'; set enable_progress_bar = false")
con.execute("set disabled_optimizers = 'statistics_propagation'")
if a.encoding:  # v4.2: as l2flags.py: load before installing; no encoding for Parquet or JSON
    try:
        con.execute("load encodings")
    except duckdb.Error:
        con.execute("install encodings; load encodings")
    orig = flowlint.reader
    flowlint.reader = lambda p: (orig(p) if str(p).endswith((".parquet", ".log", ".log.gz"))
                                 else orig(p)[:-1] + f", encoding = '{a.encoding}')")
cols, _ = flowlint.build_view(con, [a.source])
lc = next(c for c in cols if c.strip().lower() == "label")
fsql = con.execute("select sql from duckdb_views() where view_name = 'f'").fetchone()[0]
body = fsql[fsql.lower().index(" as select ") + 4:].rstrip().rstrip(";")
i = body.lower().rindex("from raw")
body = body[:i] + f', trim("{lc}"::varchar) as label from raw r0' + body[i + len("from raw"):]
con.execute("create table t as " + body)
con.execute("delete from t where src_ip is null and ts is null and fwd_pkts is null")

# Engelen et al., Table I: rows removed when appendices were fixed (net), per label.
TABLE_I = {"FTP-Patator": 49.8, "SSH-Patator": 49.3, "DoS Hulk": 30.9, "DDoS": 25.7,
           "DoS GoldenEye": 25.7, "BENIGN": 19.7, "DoS Slowhttptest": 7.1,
           "DoS slowloris": 1.5, "PortScan": 0.0}

con.execute("""create table w as
with b as (
  select label, ts, duration_us, syn, fin, coalesce(fwd_pkts, 0) + coalesce(bwd_pkts, 0) pkts,
         least(src_ip || '#' || src_port, dst_ip || '#' || dst_port)
           || '|' || greatest(src_ip || '#' || src_port, dst_ip || '#' || dst_port) k,
         hash(t) h  -- v4.2: '|' between the endpoints as l2flags; h breaks ties, so that reruns agree
  from t where proto = 6 and src_ip is not null)
select *, row_number() over (partition by k order by ts, pkts desc, duration_us desc, h) rn,
       lag(fin) over (partition by k order by ts, pkts desc, duration_us desc, h) pfin,
       lag(ts + duration_us / 1e6) over (partition by k order by ts, pkts desc, duration_us desc, h) pend
from b""")
broken = con.execute("select count(syn) = 0 or avg((syn = 0)::int) > 0.5 from w").fetchone()[0]
nosyn = "true" if broken else "syn = 0"
print(f"SYN counter broken: {broken} (then 'no SYN' is not required)")
rows = con.execute(f"""select label, count(*) n,
    count(*) filter (where rn > 1 and pkts <= 4 and {nosyn}) a,
    count(*) filter (where rn > 1 and pkts <= 4 and {nosyn} and pfin > 0) b,
    count(*) filter (where rn > 1 and pkts <= 4 and {nosyn} and pfin > 0 and ts - pend <= 5) c,
    count(*) filter (where rn > 1 and pkts <= 4 and {nosyn} and ts - pend <= 5) d
  from w group by 1 order by n desc""").fetchall()
print("TCP rows with FIN > 0: %.1f%%" % con.execute("select 100 * avg((fin > 0)::int) from w").fetchone()[0])
print(f"{'label':<28} {'TCP rows':>10} {'Table I':>8} {'A':>7} {'B':>7} {'C':>7} {'D':>7}")
for l, n, ka, kb, kc, kd in rows:
    ref = f"{TABLE_I[l]:7.1f}%" if l in TABLE_I else f"{'':>8}"
    print(f"{l[:28]:<28} {n:>10,} {ref} {100 * ka / n:6.1f}% {100 * kb / n:6.1f}% {100 * kc / n:6.1f}% {100 * kd / n:6.1f}%")
