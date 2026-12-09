"""Exploratory: Flow::Meter against zeek-flowmeter, field by field, on one capture.

    fmn_vs_zfm.py FMN_DIR ZFM_DIR

Each directory holds conn.log and flowmeter.log (JSON) from a Zeek run over the
same capture. Connections are matched on uid when both runs used the same seeds
(zeek --save-seeds / --load-seeds: every uid pair then has the same proto, 5-tuple
and start time). Otherwise on proto, 5-tuple, start time and history, leaving out
keys that more than one connection has (a port scan can open two connections with
the same ports in the same microsecond), which a key join pairs crosswise. For each
mapped pair of fields, prints the share of matched connections where the values
agree (relative tolerance 1e-6, absolute 1e-6 in zeek-flowmeter's units) and an
example of a disagreement. This mapping is the draft of the one H4(b) freezes.
"""
import os
import re
import sys

import duckdb

fmn, zfm = sys.argv[1:3]
US = 1e6  # zeek-flowmeter writes IAT, active and idle statistics in microseconds
if os.environ.get("FMN_PROFILE"):  # Flow::Meter run with FlowMeter::profile=zeek-flowmeter: no conversion
    US = 1
# (Flow::Meter expression, zeek-flowmeter column, factor applied to Flow::Meter)
MAP = [("duration", "flow_duration", 1),
       # zeek-flowmeter 1.1.0 measures flow_duration from the first to the last packet, as
       # Flow::Meter's span; 047f297 (H4b) took Zeek's duration, compared on the row above
       ("span", "flow_duration", 1),
       ("orig_pkts", "fwd_pkts_tot", 1), ("resp_pkts", "bwd_pkts_tot", 1),
       ("orig_data_pkts", "fwd_data_pkts_tot", 1), ("resp_data_pkts", "bwd_data_pkts_tot", 1),
       ("orig_header", "fwd_header_size_tot", 1), ("resp_header", "bwd_header_size_tot", 1),
       ("orig_min_seg", "fwd_header_size_min", 1), ("resp_min_seg", "bwd_header_size_min", 1),
       ("orig_payload", "fwd_pkts_payload.tot", 1), ("resp_payload", "bwd_pkts_payload.tot", 1),
       ("orig_pay_min", "fwd_pkts_payload.min", 1), ("orig_pay_max", "fwd_pkts_payload.max", 1),
       ("orig_pay_mean", "fwd_pkts_payload.avg", 1), ("orig_pay_std", "fwd_pkts_payload.std", 1),
       ("resp_pay_min", "bwd_pkts_payload.min", 1), ("resp_pay_max", "bwd_pkts_payload.max", 1),
       ("resp_pay_mean", "bwd_pkts_payload.avg", 1), ("resp_pay_std", "bwd_pkts_payload.std", 1),
       ("orig_iat_total", "fwd_iat.tot", US), ("orig_iat_min", "fwd_iat.min", US),
       ("orig_iat_max", "fwd_iat.max", US), ("orig_iat_mean", "fwd_iat.avg", US), ("orig_iat_std", "fwd_iat.std", US),
       ("resp_iat_total", "bwd_iat.tot", US), ("resp_iat_min", "bwd_iat.min", US),
       ("resp_iat_max", "bwd_iat.max", US), ("resp_iat_mean", "bwd_iat.avg", US), ("resp_iat_std", "bwd_iat.std", US),
       ("iat_total", "flow_iat.tot", US), ("iat_min", "flow_iat.min", US), ("iat_max", "flow_iat.max", US),
       ("iat_mean", "flow_iat.avg", US), ("iat_std", "flow_iat.std", US),
       ("active_min", "active.min", US), ("active_max", "active.max", US),
       ("active_mean", "active.avg", US), ("active_std", "active.std", US),
       ("idle_min", "idle.min", US), ("idle_max", "idle.max", US), ("idle_mean", "idle.avg", US), ("idle_std", "idle.std", US),
       ("orig_fin + resp_fin", "flow_FIN_flag_count", 1), ("orig_syn + resp_syn", "flow_SYN_flag_count", 1),
       ("orig_rst + resp_rst", "flow_RST_flag_count", 1), ("orig_ack + resp_ack", "flow_ACK_flag_count", 1),
       ("orig_cwr + resp_cwr", "flow_CWR_flag_count", 1), ("orig_ece + resp_ece", "flow_ECE_flag_count", 1),
       ("orig_psh", "fwd_PSH_flag_count", 1), ("resp_psh", "bwd_PSH_flag_count", 1),
       ("orig_urg", "fwd_URG_flag_count", 1), ("resp_urg", "bwd_URG_flag_count", 1),
       ("orig_init_win", "fwd_init_window_size", 1), ("resp_init_win", "bwd_init_window_size", 1),
       ("orig_bulk_pkts / greatest(orig_bulk_periods, 1)", "fwd_bulk_packets", 1),
       ("resp_bulk_pkts / greatest(resp_bulk_periods, 1)", "bwd_bulk_packets", 1),
       ("orig_bulk_bytes / greatest(orig_bulk_periods, 1)", "fwd_bulk_bytes", 1),
       ("resp_bulk_bytes / greatest(resp_bulk_periods, 1)", "bwd_bulk_bytes", 1),
       ("coalesce(orig_bulk_pkts_avg, 0)", "fwd_bulk_packets", 1), ("coalesce(resp_bulk_pkts_avg, 0)", "bwd_bulk_packets", 1),
       ("coalesce(orig_bulk_bytes_avg, 0)", "fwd_bulk_bytes", 1), ("coalesce(resp_bulk_bytes_avg, 0)", "bwd_bulk_bytes", 1)]
# zeek-flowmeter subtracts epoch seconds held as doubles: about 0.24 us error per gap at 1.7e9 s.
# Time fields are also compared with an absolute tolerance of 0.25 us per packet of the connection.
TIME = {z for _, z, _ in MAP if re.match(r"(fwd_iat|bwd_iat|flow_iat|active|idle)\.", z)}

con = duckdb.connect()
con.execute("set memory_limit='12GB'")


def load(name, d, prefix):
    fcols = {c for (c, *_) in con.execute(f"describe select * from read_json_auto('{d}/flowmeter.log', sample_size=-1)").fetchall()}
    drop = ", ".join(c for c in ("uid", "ts") if c in fcols)
    con.execute(f"""create table {name} as select uid, c.proto, c."id.orig_h" oh, c."id.orig_p" op, c."id.resp_h" rh,
        c."id.resp_p" rp, c.ts, c.history, f.* exclude ({drop})
        from read_json_auto('{d}/conn.log', sample_size=-1) c
        join read_json_auto('{d}/flowmeter.log', sample_size=-1) f using (uid)""")
    if prefix:  # Flow::Meter columns are fm.<field>
        for (c,) in con.execute(f"select column_name from (describe {name}) where column_name like '{prefix}%'").fetchall():
            con.execute(f'alter table {name} rename "{c}" to "{c[len(prefix):]}"')


load("a", fmn, "fm.")
load("b", zfm, "")
KEY = "proto, oh, op, rh, rp, ts"
na, nb = (con.execute(f"select count(*) from {t}").fetchone()[0] for t in "ab")
# uids agree when every uid pair has the same key: both runs used the same seeds
nu, nuk = con.execute(f"""select count(*), count(*) filter (where {' and '.join(f'a.{k} is not distinct from b.{k}' for k in KEY.split(', '))})
    from a join b using (uid)""").fetchone()
if nu and nu == nuk and os.environ.get("FMN_MATCH") != "key":  # FMN_MATCH=key: always on the key
    con.execute(f"""create table j as select a.* exclude (uid), b.* exclude (uid, {KEY}, history)
        from a join b using (uid)""")
    how = "uid"
else:
    # history may be null (ICMP, among others): coalesced, as a null key would never join
    one = f"""(select * exclude (n) from (select *, coalesce(history, '') hk,
        count(*) over (partition by {KEY}, coalesce(history, '')) n from {{t}}) where n = 1)"""
    nd = sum(con.execute(f"select count(*) from {t}").fetchone()[0]
             - con.execute(f"select count(*) from {one.format(t=t)}").fetchone()[0] for t in "ab")
    con.execute(f"""create table j as select a.* exclude (uid, hk), b.* exclude (uid, {KEY}, history, hk)
        from {one.format(t='a')} a join {one.format(t='b')} b using ({KEY}, hk)""")
    how = f"proto, 5-tuple, start time and history; {nd} rows sharing a key left out"
nj = con.execute("select count(*) from j").fetchone()[0]
print(f"Flow::Meter {na} rows, zeek-flowmeter {nb}, matched {nj} on {how}")
cols = {c for (c,) in con.execute("select column_name from (describe j)").fetchall()}
# optional third argument: compare only rows with (t) or without (n) truncated packets, or roles not flipped (f)
sel = sys.argv[3] if len(sys.argv) > 3 else ""
if sel and "orig_truncated" in cols:
    w = {"t": "orig_truncated + resp_truncated > 0", "n": "orig_truncated + resp_truncated = 0",
         "nf": "orig_truncated + resp_truncated = 0 and coalesce(history, '') not like '^%'"}[sel]
    con.execute(f"create or replace table j as select * from j where {w}")
    print(f"selection {w}: {con.execute('select count(*) from j').fetchone()[0]} rows")
for expr, z, f in MAP:
    names = set(re.findall(r"[a-z_]+", expr)) - {"greatest", "coalesce"}
    if z not in cols or not names <= cols:
        print(f"  {'missing':>9}  {expr} ~ {z}")
        continue
    x = f"(({expr}) * {f})"
    y = f'"{z}"'
    # v4.2: agreement counted over the same rows as the denominator. A connection with neither
    # value agreed by "is not distinct from" but was not in n, so shares could exceed 100%.
    some = f"({y} is not null or {x} is not null)"
    q = f"""select count(*) filter (where {some} and ({x} is not distinct from {y} or abs({x} - {y}) <= 1e-6 + 1e-6 * abs({y}))),
        count(*) filter (where {some}) from j"""
    eq, n = con.execute(q).fetchone()
    tq = ""
    if z in TIME or z == "flow_duration":
        tol = "0.25 * (orig_pkts + resp_pkts)" + (" * 1e-6" if z == "flow_duration" else "")
        teq = con.execute(f"""select count(*) filter (where {some} and ({x} is not distinct from {y} or abs({x} - {y}) <= {tol}))
            from j""").fetchone()[0]
        tq = f"  ({teq / n if n else 0:.4%} within 0.25 us/packet)"
    ex = con.execute(f"""select proto, {x}, {y}, history from j
        where not ({x} is not distinct from {y} or abs({x} - {y}) <= 1e-6 + 1e-6 * abs({y})) limit 1""").fetchall()
    print(f"  {eq / n if n else 0:9.4%}  {expr} ~ {z}{tq}" + (f"   e.g. {ex[0]}" if ex else ""))
