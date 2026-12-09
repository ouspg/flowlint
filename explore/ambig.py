"""Part B groundwork, released CSV only: how often B's matching key is ambiguous.

    ambig.py DIR [ENCODING]

Key: day file, protocol, the unordered pair of (address, port) endpoints, and the
start time at the CSV's resolution (minutes; Monday seconds), with the 12-hour
clock folded to 24 hours by the capture window (9 a.m. to 5 p.m.: hours 1-7 are
p.m.). A row is ambiguous when another row of the same file has the same key,
since the CSV cannot order them. Also reports the share with a minute key only
(Monday truncated to minutes), the label mix of ambiguous rows, and whether
ambiguous groups mix labels.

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
parts = []
for f in sorted(glob.glob(os.path.join(sys.argv[1], "*.csv"))):
    parts.append(f"""select '{os.path.basename(f).split('.')[0]}' dfile, row_number() over () rn, *
        from read_csv('{f}', all_varchar=true, header=true{OPT})""")
c.execute("create table raw as " + " union all by name ".join(parts))
c.execute(r"""create table t as select dfile, rn, trim("Label") lab, trim("Protocol") proto,
    least(trim("Source IP") || ':' || trim("Source Port"), trim("Destination IP") || ':' || trim("Destination Port")) e1,
    greatest(trim("Source IP") || ':' || trim("Source Port"), trim("Destination IP") || ':' || trim("Destination Port")) e2,
    trim("Timestamp") ts,
    cast(regexp_extract(trim("Timestamp"), ' (\d+):', 1) as int) h12,
    cast(regexp_extract(trim("Timestamp"), ' \d+:(\d\d)', 1) as int) mi,
    try_cast(regexp_extract(trim("Timestamp"), ' \d+:\d\d:(\d\d)$', 1) as int) se
    from raw where "Timestamp" is not null and trim("Timestamp") <> ''""")
c.execute("alter table t add column h24 int")
c.execute("update t set h24 = case when h12 between 1 and 7 then h12 + 12 else h12 end")
n = c.execute("select count(*) from t").fetchone()[0]
print(f"rows {n}; labels: " + ", ".join(f"{l} {k}" for l, k in c.execute(
    "select lab, count(*) from t group by 1 order by 2 desc").fetchall()))
print("hours after folding:", c.execute("select min(h24), max(h24) from t").fetchone())
for name, key in (("CSV resolution (Monday seconds, else minutes)", "dfile, proto, e1, e2, h24, mi, se"),
                  ("minutes everywhere", "dfile, proto, e1, e2, h24, mi")):
    c.execute(f"create or replace table g as select *, count(*) over (partition by {key}) k, "
              f"count(distinct lab) over (partition by {key}) nl from t")
    amb, mixed = c.execute("select count(*) filter (where k > 1), count(*) filter (where nl > 1) from g").fetchone()
    print(f"\n== key at {name}: ambiguous {amb} of {n} ({amb / n:.2%}); in groups mixing labels {mixed}")
    for d, k, a in c.execute("select dfile, count(*), count(*) filter (where k > 1) from g group by 1 order by 1").fetchall():
        print(f"   {d:45s} {a:8d}/{k:<8d} {a / k:6.2%}")
    print("   by label:")
    for l, k, a in c.execute("select lab, count(*), count(*) filter (where k > 1) from g group by 1 order by 2 desc").fetchall():
        print(f"   {l:30s} {a:8d}/{k:<8d} {a / k:6.2%}")
    print("   group sizes:", c.execute("select list(struct_pack(size := k, groups := n)) from "
                                     "(select k, count(*) // k n from g where k > 1 group by k order by k limit 8)").fetchone()[0])
