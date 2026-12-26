import sys, duckdb
rel, ours = sys.argv[1], sys.argv[2]
con = duckdb.connect()
cols = "src_ip, src_port, dst_ip, dst_port, duration, packets_count::int p, fwd_packets_count::int f, bwd_packets_count::int b, syn_flag_counts::int s, fin_flag_counts::int fi, rst_flag_counts::int r"
con.execute(f"create table rel as select {cols}, strptime(timestamp, '%Y-%m-%d %H:%M:%S.%f') t from read_csv('{rel}', all_varchar=true)")
con.execute(f"create table ours as select {cols}, strptime(timestamp, '%Y-%m-%d %H:%M:%S.%f') - interval 7 hour t from read_csv('{ours}', all_varchar=true)")
con.execute("create table j as select r.*, o.p op, o.f of_, o.b ob, o.duration od, o.r orr from rel r join ours o using (src_ip, src_port, dst_ip, dst_port, t) where r.p <> o.p")
print("differing rows:", con.execute("select count(*) from j").fetchone()[0])
print("release minus ours, packets (top):")
for x in con.execute("select p - op d, count(*) n from j group by d order by n desc limit 8").fetchall(): print("  ", x)
print("which direction differs: fwd only / bwd only / both:", con.execute("select count(*) filter (where f<>of_ and b=ob), count(*) filter (where b<>ob and f=of_), count(*) filter (where f<>of_ and b<>ob) from j").fetchone())
print("release more / fewer packets:", con.execute("select count(*) filter (where p>op), count(*) filter (where p<op) from j").fetchone())
print("same duration in both:", con.execute("select count(*) filter (where duration = od), count(*) from j").fetchone())
print("examples:")
for x in con.execute("select src_ip, src_port, dst_ip, dst_port, strftime(t, '%H:%M:%S.%f'), duration, od, p, op, f, of_, b, ob from j order by abs(p-op) desc limit 3").fetchall(): print("  ", x)
for x in con.execute("select src_ip, src_port, dst_ip, dst_port, strftime(t, '%H:%M:%S.%f'), duration, od, p, op, f, of_, b, ob from j where abs(p-op)=1 limit 3").fetchall(): print("  ", x)
