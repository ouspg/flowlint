import sys, duckdb
rel, ours, a, ap, b, bp = sys.argv[1:7]
con = duckdb.connect()
cols = "src_ip, src_port, dst_ip, dst_port, timestamp, duration, packets_count, fwd_packets_count, bwd_packets_count, syn_flag_counts, fin_flag_counts, rst_flag_counts"
con.execute(f"create view rel as select {cols}, strptime(timestamp, '%Y-%m-%d %H:%M:%S.%f') t from read_csv('{rel}', all_varchar=true)")
con.execute(f"create view ours as select {cols}, strptime(timestamp, '%Y-%m-%d %H:%M:%S.%f') - interval 7 hour t from read_csv('{ours}', all_varchar=true)")
for n in ("rel", "ours"):
    print(n)
    for r in con.execute(f"select src_ip, src_port, strftime(t, '%H:%M:%S.%f') ts, duration, packets_count p, fwd_packets_count f, bwd_packets_count b, syn_flag_counts s, fin_flag_counts fi, rst_flag_counts r from {n} where (src_ip=? and src_port=? and dst_ip=? and dst_port=?) or (src_ip=? and src_port=? and dst_ip=? and dst_port=?) order by t", [a, ap, b, bp, b, bp, a, ap]).fetchall():
        print("  ", r)
