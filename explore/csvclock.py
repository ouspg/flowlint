"""Part B groundwork, released CSV only: timestamp formats, hours and label windows per file.

    csvclock.py DIR
"""
import glob
import os
import sys

import duckdb

c = duckdb.connect()
c.execute("set memory_limit='16GB'")
for f in sorted(glob.glob(os.path.join(sys.argv[1], "*.csv"))):
    c.execute(f"""create or replace table t as select trim("Timestamp") ts, trim("Label") lab
                  from read_csv('{f}', all_varchar=true, header=true, ignore_errors=true, null_padding=true)
                  where "Timestamp" is not null and trim("Timestamp") <> ''""")
    n, nsec, nmin = c.execute(r"""select count(*), count(*) filter (where regexp_matches(ts, ':\d\d:\d\d$')),
                                 count(*) filter (where regexp_matches(ts, '^\d+/\d+/\d{4} \d+:\d\d$')) from t""").fetchone()
    hours = c.execute(r"""select cast(regexp_extract(ts, ' (\d+):', 1) as int) h, count(*) from t group by 1 order by 1""").fetchall()
    dates = c.execute("select list(distinct split_part(ts, ' ', 1)) from t").fetchone()[0]
    print(f"== {os.path.basename(f)}: {n} rows, with seconds {nsec}, H:mm only {nmin}; dates {dates[:4]}")
    print("   hours:", " ".join(f"{h}:{k}" for h, k in hours))
    for lab, a, b, k in c.execute("""select lab, min(ts), max(ts), count(*) from t where lab <> 'BENIGN'
                                     group by 1 order by 2""").fetchall():
        print(f"   {lab:30s} {k:8d}  first {a}  last {b}")
