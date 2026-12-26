# Bound the extractor's idle timeout from a flow CSV alone.
# Lower bound: the largest packet gap inside one row (packet_IAT_max).
# Upper bound: the smallest gap between consecutive rows of one connection
# when the earlier row was not closed by two FINs or a RST.
import sys, duckdb
for f in sys.argv[1:]:
    q = f"""
    with r as (select src_ip, src_port, dst_ip, dst_port, protocol,
                      epoch(timestamp::timestamp) t, duration d, packets_count n,
                      packet_IAT_max::double iat, fin_flag_counts fin, rst_flag_counts rst
               from read_csv_auto('{f}')),
    s as (select *, least(src_ip||':'||src_port, dst_ip||':'||dst_port) a,
                    greatest(src_ip||':'||src_port, dst_ip||':'||dst_port) b from r),
    g as (select *, t - lag(t + d) over w gap, lag(fin) over w pfin, lag(rst) over w prst
          from s window w as (partition by a, b, protocol order by t))
    select count(*),
           max(iat) filter (n >= 2), max(iat) filter (n >= 2 and iat <= d + 1e-6),
           count(*) filter (iat > 60 and iat <= d + 1e-6),
           min(gap) filter (pfin < 2 and prst = 0 and gap > 30),
           count(*) filter (pfin < 2 and prst = 0 and gap between 60 and 300)
    from g"""
    rows, imax, imax_ok, over60, gmin, g60_300 = duckdb.sql(q).fetchall()[0]
    print(f.rsplit('/', 1)[-1], f"rows {rows}; max IAT {imax:.3f} (consistent with duration: {imax_ok:.3f}, {over60} rows > 60 s);"
          f" smallest unclosed gap > 30 s between rows {gmin if gmin is None else round(gmin, 3)}; unclosed gaps 60-300 s: {g60_300}")
