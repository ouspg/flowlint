import sys, duckdb
rel, ours = sys.argv[1], sys.argv[2]
con = duckdb.connect()
cols = "src_ip, src_port, dst_ip, dst_port, timestamp, duration, packets_count, fwd_packets_count, bwd_packets_count, syn_flag_counts, fin_flag_counts, rst_flag_counts"
con.execute(f"create table rel as select {cols}, strptime(timestamp, '%Y-%m-%d %H:%M:%S.%f') t from read_csv('{rel}', all_varchar=true)")
con.execute(f"create table ours as select {cols}, strptime(timestamp, '%Y-%m-%d %H:%M:%S.%f') - interval 7 hour t from read_csv('{ours}', all_varchar=true)")
con.execute("create table miss as select r.* from rel r anti join ours o on (o.src_ip, o.src_port, o.dst_ip, o.dst_port, o.t) = (r.src_ip, r.src_port, r.dst_ip, r.dst_port, r.t)")
con.execute("create table extra as select o.* from ours o anti join rel r on (o.src_ip, o.src_port, o.dst_ip, o.dst_port, o.t) = (r.src_ip, r.src_port, r.dst_ip, r.dst_port, r.t)")
print("released rows unmatched:", con.execute("select count(*) from miss").fetchone()[0], " our rows unmatched:", con.execute("select count(*) from extra").fetchone()[0])
con.execute("""create table near as select m.*, (select min(abs(epoch(o.t) - epoch(m.t))) from ours o where (o.src_ip,o.src_port,o.dst_ip,o.dst_port)=(m.src_ip,m.src_port,m.dst_ip,m.dst_port)) dt,
   (select min(abs(epoch(o.t) - epoch(m.t))) from ours o where (o.src_ip,o.src_port,o.dst_ip,o.dst_port)=(m.dst_ip,m.dst_port,m.src_ip,m.src_port)) dtrev from miss m""")
print("by nearest row of ours on the same 5-tuple (same direction / reversed):")
for r in con.execute("""select case when dt is null and dtrev is null then 'no row on the 5-tuple either way'
      when dt is null then 'only reversed direction' when dt < 1e-3 then 'same direction, < 1 ms off' when dt < 1 then 'same direction, < 1 s off'
      else 'same direction, >= 1 s off' end k, count(*) from near group by k order by 2 desc""").fetchall(): print("  ", r)
print("the 249 with no row either way, by endpoint involving the capture host 10.10.50.208:")
for r in con.execute("""select (src_ip='10.10.50.208' or dst_ip='10.10.50.208') sensor, count(*) from near where dt is null and dtrev is null group by 1""").fetchall(): print("  ", r)
print("  top pairs:")
for r in con.execute("""select src_ip, dst_ip, dst_port, count(*) n from near where dt is null and dtrev is null group by all order by n desc limit 6""").fetchall(): print("    ", r)
print("the rest (162), sensor involved:", con.execute("select count(*) filter (where src_ip='10.10.50.208' or dst_ip='10.10.50.208'), count(*) from near where not (dt is null and dtrev is null)").fetchone())
print("our 138 unmatched rows, by shape:")
for r in con.execute("select packets_count, syn_flag_counts, fin_flag_counts, rst_flag_counts, count(*) n from extra group by all order by n desc limit 5").fetchall(): print("    ", r)
print("examples of the 162 (released row, then our rows on the same 5-tuple within 2 s):")
for m in con.execute("select src_ip,src_port,dst_ip,dst_port,timestamp,duration,packets_count,fwd_packets_count,bwd_packets_count,syn_flag_counts,fin_flag_counts,rst_flag_counts, t from near where dt is not null and dt < 1 order by dt limit 3").fetchall():
    print("  rel ", m[:12])
    for o in con.execute("select timestamp,duration,packets_count,fwd_packets_count,bwd_packets_count,syn_flag_counts,fin_flag_counts,rst_flag_counts from ours where (src_ip,src_port,dst_ip,dst_port)=(?,?,?,?) and abs(epoch(t)-epoch(?::timestamp))<2 order by t", [m[0],m[1],m[2],m[3],m[12]]).fetchall(): print("  ours", o)
    for o in con.execute("select timestamp,duration,packets_count,fwd_packets_count,bwd_packets_count,syn_flag_counts,fin_flag_counts,rst_flag_counts from rel where (src_ip,src_port,dst_ip,dst_port)=(?,?,?,?) and abs(epoch(t)-epoch(?::timestamp))<2 order by t", [m[0],m[1],m[2],m[3],m[12]]).fetchall(): print("  rel*", o)
