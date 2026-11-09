#!/usr/bin/env python3
"""Join zeek-flowmeter's or Flow::Meter's flowmeter.log to Zeek's conn.log on uid, for flowlint.

    zfm_join.py CONN_LOG FLOWMETER_LOG OUT.parquet

flowmeter.log carries only the uid, so the addresses, ports, protocol and start
time come from conn.log. Both logs may be Zeek TSV or JSON (LogAscii::use_json).
"""
import sys

import duckdb


def read(path):
    with open(path) as fh:
        first = fh.readline()
    if first.lstrip().startswith("{"):
        # Zeek omits unset fields, so a sample can miss columns: scan all rows.
        return f"read_json_auto('{path}', sample_size = -1)"
    # Zeek TSV: column names on the '#fields' line, other '#' lines are metadata.
    with open(path) as fh:
        names = next(l for l in fh if l.startswith("#fields")).rstrip("\n").split("\t")[1:]
    cols = "{" + ", ".join(f"'{n}': 'VARCHAR'" for n in names) + "}"
    return (f"read_csv('{path}', delim = '\t', header = false, comment = '#', "
            f"nullstr = ['-', '(empty)'], columns = {cols})")


def main():
    conn, fm, out = sys.argv[1:4]
    con = duckdb.connect()
    con.execute(f"create view c as select * from {read(conn)}")
    con.execute(f"create view m as select * from {read(fm)}")
    # conn.log's own counters keep their names; flowmeter's columns are distinct.
    # Flow::Meter's log repeats conn.log's ts; one copy, or it reads as a feature.
    mcols = [r[0] for r in con.execute("describe m").fetchall()]
    drop = ", ".join(c for c in ("uid", "ts") if c in mcols)
    con.execute(f"copy (select c.*, m.* exclude ({drop}) from c join m using (uid)) to '{out}' (format parquet)")
    n_c, n_m, n = con.execute(f"select (select count(*) from c), (select count(*) from m), "
                              f"(select count(*) from read_parquet('{out}'))").fetchone()
    print(f"conn.log {n_c} rows, flowmeter.log {n_m} rows, joined {n}", file=sys.stderr)


if __name__ == "__main__":
    main()
