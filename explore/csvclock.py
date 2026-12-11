"""Part B groundwork, released CSV only: timestamp formats, hours and label windows per file.

    csvclock.py DIR [ENCODING]

ENCODING (v4.2) is passed to read_csv: CIC-IDS2017 as released writes its web-attack labels
in Windows-1252, so give windows-1252 there, or run on a UTF-8 copy.
"""
import glob
import os
import sys

import duckdb

c = duckdb.connect()
c.execute("set memory_limit='16GB'")
ENC = sys.argv[2] if len(sys.argv) > 2 else None
if ENC:
    try:
        c.execute("load encodings")
    except duckdb.Error:
        c.execute("install encodings; load encodings")
OPT = f", encoding = '{ENC}'" if ENC else ""
for f in sorted(glob.glob(os.path.join(sys.argv[1], "*.csv"))):
    c.execute(f"""create or replace table t as select trim("Timestamp") ts, trim("Label") lab
                  from read_csv('{f}', all_varchar=true, header=true, ignore_errors=true, null_padding=true{OPT})
                  where "Timestamp" is not null and trim("Timestamp") <> ''""")
    n, nsec, nmin = c.execute(r"""select count(*), count(*) filter (where regexp_matches(ts, ':\d\d:\d\d$')),
                                 count(*) filter (where regexp_matches(ts, '^\d+/\d+/\d{4} \d+:\d\d$')) from t""").fetchone()
    hours = c.execute(r"""select cast(regexp_extract(ts, ' (\d+):', 1) as int) h, count(*) from t group by 1 order by 1""").fetchall()
    dates = c.execute("select list(distinct split_part(ts, ' ', 1)) from t").fetchone()[0]
    print(f"== {os.path.basename(f)}: {n} rows, with seconds {nsec}, H:mm only {nmin}; dates {dates[:4]}")
    print("   hours:", " ".join(f"{h}:{k}" for h, k in hours))
    # v4.2: first and last by parsed time (as text, 10:00 sorted before 9:00)
    tp = "try_strptime(ts, ['%d/%m/%Y %H:%M:%S', '%d/%m/%Y %H:%M'])"
    for lab, a, b, k in c.execute(f"""select lab, arg_min(ts, {tp}), arg_max(ts, {tp}), count(*) from t where lab <> 'BENIGN'
                                     group by 1 order by min({tp})""").fetchall():
        print(f"   {lab:30s} {k:8d}  first {a}  last {b}")
