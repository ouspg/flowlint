"""Simulate NTLFlowLyzer's rows from zeek-flowmeter output (exploratory).

    zfm_ntlsim.py JOINED.parquet OUT.parquet

JOINED is zfm_join.py output (flowmeter.log joined to conn.log). The output keeps
its columns, so flowlint and l2flags read it as zeek-flowmeter, but applies what
NTLFlowLyzer does differently (d99cd53, checked on the flow-definition probe):
  - IPv4 TCP only;
  - a connection closed with a FIN each way loses its final packet, which becomes
    a one-packet flow of its own, no SYN or FIN, no payload, duration 0;
  - no 120 s cut (Zeek's flows are not cut either);
  - a one-packet flow, split off or not, has its capture time (epoch seconds) as
    every inter-arrival statistic (calculate_IAT in features/utils.py).
Feature values other than counts, flags, payload and duration are copied from the
connection and mean nothing on the split-off rows; the simulation is for flags
that depend on rows, counts and flags, not for feature distributions.
"""
import sys

import duckdb

src, out = sys.argv[1:3]
con = duckdb.connect()
con.execute(f"""create view j as select * from read_parquet('{src}')
    where proto = 'tcp' and "id.orig_h" not like '%:%'""")
# Zeek history: F = originator FIN, f = responder FIN; SF = normal establishment and close.
con.execute("""create view closed as select * from j
    where conn_state = 'SF' and history like '%F%' and history like '%f%'""")
con.execute(f"""create view sim as
    select * replace (
        case when uid in (select uid from closed) then fwd_pkts_tot - 1 else fwd_pkts_tot end as fwd_pkts_tot)
    from j
    union all by name
    select * replace (
        uid || '-ack' as uid, ts + coalesce(duration, 0) as ts, 0.0 as duration,
        1 as fwd_pkts_tot, 0 as bwd_pkts_tot, 0.0 as flow_duration,
        0 as "flow_SYN_flag_count", 0 as "flow_FIN_flag_count", 0 as "flow_RST_flag_count",
        0.0 as "flow_pkts_payload.max", 0.0 as "flow_pkts_payload.min",
        0.0 as flow_pkts_per_sec, 0.0 as payload_bytes_per_second)
    from closed""")
con.execute(f"""copy (
    select * replace (
        case when fwd_pkts_tot + bwd_pkts_tot = 1 then ts else "flow_iat.max" end as "flow_iat.max",
        case when fwd_pkts_tot + bwd_pkts_tot = 1 then ts else "flow_iat.avg" end as "flow_iat.avg",
        case when fwd_pkts_tot + bwd_pkts_tot = 1 then ts else "flow_iat.min" end as "flow_iat.min")
    from sim
) to '{out}' (format parquet)""")
n_j, n_c, n = con.execute(f"""select (select count(*) from j), (select count(*) from closed),
    (select count(*) from read_parquet('{out}'))""").fetchone()
print(f"IPv4 TCP connections {n_j}, closed with both FINs {n_c}, simulated rows {n}", file=sys.stderr)
