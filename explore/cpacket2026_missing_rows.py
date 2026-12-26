import sys, duckdb
rel, ours = sys.argv[1], sys.argv[2]
con = duckdb.connect()
cols = "src_ip, src_port, dst_ip, dst_port, timestamp, duration, packets_count, fwd_packets_count, bwd_packets_count, syn_flag_counts, fin_flag_counts, rst_flag_counts, ack_flag_counts"
con.execute(f"create view rel as select {cols} from read_csv('{rel}', all_varchar=true)")
# ours is EEST (UTC+3, NTLFlowLyzer writes local time), the release EDT (UTC-4): shift ours 7 h to the release's clock, keep the microseconds as text
con.execute(f"""create view ours as select * replace (strftime(strptime(timestamp, '%Y-%m-%d %H:%M:%S.%f') - interval 7 hour, '%Y-%m-%d %H:%M:%S.%f') as timestamp)
  from (select {cols} from read_csv('{ours}', all_varchar=true))""")
print("rows rel/ours:", con.execute("select (select count(*) from rel), (select count(*) from ours)").fetchone())
key = "src_ip, src_port, dst_ip, dst_port, timestamp"
con.execute(f"create table miss as select * from rel r where not exists (select 1 from ours o where (o.src_ip, o.src_port, o.dst_ip, o.dst_port, o.timestamp) = (r.src_ip, r.src_port, r.dst_ip, r.dst_port, r.timestamp))")
print("released rows with no row at the same key in ours:", con.execute("select count(*) from miss").fetchone()[0])
print("their shape (packets, syn, fin) most common:")
for r in con.execute("select packets_count, syn_flag_counts, fin_flag_counts, rst_flag_counts, count(*) n from miss group by all order by n desc limit 6").fetchall(): print("  ", r)
print("same key, different packet counts:", con.execute("select count(*) from rel r join ours o using (src_ip, src_port, dst_ip, dst_port, timestamp) where r.packets_count <> o.packets_count").fetchone()[0])
print("example: a missing row with a FIN and no SYN, and every row of ours on its 5-tuple")
ex = con.execute("select * from miss where fin_flag_counts <> '0' and syn_flag_counts = '0' order by timestamp limit 1").fetchone()
print("  missing:", ex)
for r in con.execute("select * from ours where src_ip=? and src_port=? and dst_ip=? and dst_port=? order by timestamp", [ex[0], ex[1], ex[2], ex[3]]).fetchall(): print("  ours:   ", r)
for r in con.execute("select * from rel where src_ip=? and src_port=? and dst_ip=? and dst_port=? order by timestamp", [ex[0], ex[1], ex[2], ex[3]]).fetchall(): print("  rel:    ", r)
