import sys, duckdb
con = duckdb.connect()
for name, p in (("released (copies)", sys.argv[1]), ("public, no copies", sys.argv[2])):
    q = f"""with t as (select try_cast(fin_flag_counts as int) fin, try_cast(syn_flag_counts as int) syn,
                try_cast(rst_flag_counts as int) rst, try_cast(fwd_packets_count as int) fp, try_cast(bwd_packets_count as int) bp,
                try_cast(packets_count as int) n from read_csv('{p}', all_varchar=true) where protocol in ('6','TCP'))
      select count(*),
        count(*) filter (where fin > 2), count(*) filter (where syn > 2), count(*) filter (where fin > 1 and bp <= 1 and fp <= 2),
        count(*) filter (where fin > n), count(*) filter (where syn > 1 and fin = 0 and rst = 0 and bp = 0)
      from t"""
    n, fin2, syn2, finsmall, finn, synrep = con.execute(q).fetchone()
    pct = lambda k: f"{k} ({100*k/n:.2f}%)"
    print(f"{name}: TCP rows {n}; FIN>2 {pct(fin2)}; SYN>2 {pct(syn2)}; FIN>1 in a flow of <=2 fwd and <=1 bwd pkts {pct(finsmall)}; FIN>packets {pct(finn)}; one-way SYN>1 {pct(synrep)}")
