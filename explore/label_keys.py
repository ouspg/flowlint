"""Exploratory (post-v4.2, unregistered): rows of one connection key that carry different labels.

    label_keys.py DUMP.parquet [DUMP.parquet ...] [--name NAME]

DUMP: the per-row file l2flags.py --dump writes (flowlint's view f and level-2 flags).

After Gong et al.'s FlowTrace-IDB audit (MILCOM 2026, doi:10.1109/MILCOM67113.2026.11820239),
which counts public CSV keys (undirected 5-tuple and protocol) whose rows carry more than one
label. Their keys span the whole release; here a key is counted within one calendar day (UTC
date of the start time), since source ports recur across days. Labels are compared
lower-cased and trimmed, with a trailing " - Attempted" (Engelen et al.'s and Liu et al.'s
releases) folded into its attack.

Each key-day with more than one label falls in the first class that fits:

  S  split rows: the labels agree once the split-off rows (l2flags' appendix flag: TCP,
     <= 4 packets, not the first row on the key, no SYN where the counter works) are removed
  A  attacks only: the remaining rows carry two or more attack labels and no benign one
     (one key reused by successive attacks, e.g. through a NAT)
  R  reversed benign: every remaining benign row runs opposite to the attack rows (its
     source endpoint is the attack rows' destination endpoint)
  B  the rest: benign and attack rows in the same direction

Benign: a label that is benign, normal or background. Prints aggregates only, per protocol:
keys, key-days, mixed key-days per class with their rows, and the commonest label sets per
class. No addresses or ports (--rows writes them to a file, for matching against packets).
"""
import argparse
import duckdb

ap = argparse.ArgumentParser()
ap.add_argument("dumps", nargs="+")
ap.add_argument("--name", default=None)
ap.add_argument("--memory-limit", default="8GB")
ap.add_argument("--threads", type=int, default=4)
ap.add_argument("--top", type=int, default=6)
ap.add_argument("--rows", default=None, metavar="PARQUET",
                help="also write every row of a mixed key-day with its class (addresses included: local use only)")
a = ap.parse_args()

con = duckdb.connect()
con.execute(f"set memory_limit = '{a.memory_limit}'")
con.execute(f"set threads = {a.threads}")
src = "[" + ", ".join("'" + p.replace("'", "''") + "'" for p in a.dumps) + "]"

con.execute(f"""
create temp table t as
select proto, appendix, ts, label, src_ip, src_port, dst_ip, dst_port,
  coalesce(to_timestamp(ts)::date::varchar, '?') d,
  src_ip || '|' || src_port s_ep, dst_ip || '|' || dst_port d_ep,
  case when src_ip < dst_ip or (src_ip = dst_ip and src_port <= dst_port)
       then src_ip || '|' || src_port || '|' || dst_ip || '|' || dst_port
       else dst_ip || '|' || dst_port || '|' || src_ip || '|' || src_port end k,
  regexp_replace(lower(trim(label)), ' - attempted$', '') lab
from read_parquet({src})
where src_ip is not null and dst_ip is not null and label is not null and proto in (6, 17)
""")
con.execute("""
create temp table t2 as select *, regexp_matches(lab, '^(benign|normal|background)$') ben,
  coalesce(appendix, false) app from t
""")
con.execute("""
create temp table kd as
select proto, k, d, count(*) n, count(distinct lab) nl,
  count(distinct lab) filter (where not app) nl_r,
  count(*) filter (where not app and ben) nb_r,
  list(distinct lab order by lab) labs
from t2 group by proto, k, d
""")
# direction test for key-days with benign and attack rows left after removing split rows
con.execute("""
create temp table rev as
with m as (select proto, k, d from kd where nl > 1 and nl_r > 1 and nb_r > 0),
r as (select t2.* from t2 join m using (proto, k, d) where not app),
att as (select distinct proto, k, d, s_ep from r where not ben)
select r.proto, r.k, r.d, bool_and(att.s_ep is null) all_reversed
from r left join att on att.proto = r.proto and att.k = r.k and att.d = r.d and att.s_ep = r.s_ep
where r.ben group by r.proto, r.k, r.d
""")
con.execute("""
create temp table cls as
select kd.*, case
  when nl_r <= 1 then 'S'
  when nb_r = 0 then 'A'
  when rev.all_reversed then 'R'
  else 'B' end c
from kd left join rev using (proto, k, d) where nl > 1
""")

if a.rows:
    con.execute(f"""copy (select t2.*, cls.c from t2 join cls using (proto, k, d))
                    to '{a.rows}' (format parquet)""")

name = a.name or ", ".join(a.dumps)
print(f"label_keys: {name}")
labs = con.execute("select lab, ben, count(*) from t2 group by all order by 3 desc").fetchall()
print("labels (rows with addresses, TCP and UDP): " + ", ".join(
    f"{l}{' [benign]' if b else ''} {n:,}" for l, b, n in labs[:20]) + (" ..." if len(labs) > 20 else ""))
for proto, pn in ((6, "TCP"), (17, "UDP")):
    keys, kds, rows = con.execute(
        f"select count(distinct k), count(*), coalesce(sum(n), 0) from kd where proto = {proto}").fetchone()
    if not kds:
        print(f"\n{pn}: no rows")
        continue
    mixed, mrows = con.execute(f"select count(*), coalesce(sum(n), 0) from cls where proto = {proto}").fetchone()
    print(f"\n{pn}: {rows:,} rows, {keys:,} keys, {kds:,} key-days; mixed {mixed:,} key-days "
          f"({100 * mixed / kds:.2f}%), {mrows:,} rows")
    for c in "SARB":
        n, r = con.execute(f"select count(*), coalesce(sum(n), 0) from cls where proto = {proto} and c = '{c}'").fetchone()
        print(f"  {c} {n:>10,} key-days {r:>12,} rows")
        if n:
            for ls, m in con.execute(f"""select array_to_string(labs, ' + '), count(*) from cls
                    where proto = {proto} and c = '{c}' group by 1 order by 2 desc limit {a.top}""").fetchall():
                print(f"      {m:>10,}  {ls[:110]}")
    if proto == 6:
        rb, rr = con.execute("""select count(*) filter (where ben and not app),
            count(*) filter (where ben and not app and c = 'R')
            from t2 left join (select proto, k, d, c from cls) using (proto, k, d) where proto = 6""").fetchone()
        print(f"  benign rows in R key-days: {rr:,} of {rb:,} benign non-split TCP rows")
