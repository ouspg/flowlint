"""Level 2: extractor artifacts per row, against the label (aggregates only).

    l2flags.py FLOWLINT_DIR SOURCE... [--label-col auto|NAME|none]
                                      [--label-from-file REGEX]
                                      [--rt-list FILE [--rt-key KEY]]

Builds flowlint's view f (FLOWLINT_DIR: the frozen version to use), then flags each
row the way the aggregate checks count it:

  appendix       TCP, <= 4 packets, not the first flow on its undirected 5-tuple, and
                 no SYN (any SYN count where the counter is broken) - split_after_first_fin
  appendix_5s    appendix, and the row starts within 5 s of the end of the previous row on
                 its 5-tuple (v4; the later rows of slow connections are no appendices)
  continuation   TCP, the previous flow on the 5-tuple ran the full flow timeout and this
                 one starts within 2 s of it, no SYN (timing alone where broken) - timeout_splits
  zero_dur_rate  duration 0 and a NaN or infinite rate - infinite_rates
  duplicate      an exact duplicate of an earlier row - post_processing
  proto0         protocol 0 - icmp_missing, unsupported_traffic
  oversized      a packet longer than an Ethernet frame (1,514 bytes; segmentation offload
                 at the capturing host, or jumbo frames) - offload_frames
  v6_zero_flags  IPv6 TCP with all flags and windows zero - ipv6_zero_flags
  iat_ts         an inter-arrival time that is the row's own capture time (exploratory,
                 after v3-l2: NTLFlowLyzer's one-packet flows) - iat_timestamp

Label: the dataset's Label column (auto: a column whose name is "label" in any case
or spacing), the first group of REGEX on the file name, or with --rt-list "red team"
when either endpoint is in the list (one address or CIDR per line; the list is never
printed) and "other" otherwise. Without a label every row is "all", which checks the
flag totals against the aggregate checks.

Prints, per flag: rows flagged; mutual information between flag and label with both
uncertainty coefficients, U(flag|label) = MI/H(flag) and U(label|flag) = MI/H(label);
per label: rows, flagged, share, share of the flagged rows vs of all rows, and against
the reference label the risk ratio (95% CI, log method) and risk difference (95% CI,
Newcombe's hybrid score); labels under 1,000 rows get no ratio or difference; and
the minute-of-hour profile. Nothing row- or host-level.
"""
import argparse
import ipaddress
import math
import sys

import duckdb


def load_address_list(path, key=None):
    """Networks from an address list: a YAML list, a YAML mapping (the list under KEY, or
    the mapping's only list), or one address or CIDR per line ('#' comments). Reading no
    network is an error: an empty list would label every row 'other'."""
    with open(path) as fh:
        raw = fh.read()
    try:
        import yaml
        data = yaml.safe_load(raw)
    except Exception:   # no PyYAML, or not YAML: read lines
        data = None
    if isinstance(data, dict):
        lists = [v for v in data.values() if isinstance(v, list)]
        if key is not None:
            entries = data.get(key) or []
        else:
            if len(lists) != 1:
                sys.exit(f"{path}: {len(lists)} lists in the mapping; name one with --rt-key")
            entries = lists[0]
    elif isinstance(data, list):
        entries = data
    else:               # bare lines fold into one YAML scalar
        entries = [ln.split("#", 1)[0] for ln in raw.splitlines()]
    nets, bad = set(), 0
    for e in entries:
        e = str(e).strip()
        if e:
            try:
                nets.add(ipaddress.ip_network(e, strict=False))
            except ValueError:
                bad += 1
    if not nets:
        sys.exit(f"{path}: no usable address or CIDR")
    print(f"address list: {len(nets)} networks" + (f", {bad} unparseable entries skipped" if bad else ""),
          file=sys.stderr)
    # v4.2: indexed here, once: network addresses by (IP version, prefix length)
    by = {}
    for n in nets:
        by.setdefault((n.version, n.prefixlen), set()).add(int(n.network_address))
    return by


def in_list(ip, by):
    """Is ip inside any listed network? One set lookup per prefix length in the list."""
    try:
        x = ipaddress.ip_address(ip)
    except ValueError:
        return False
    bits = 32 if x.version == 4 else 128
    v = int(x)
    return any(v >> (bits - L) << (bits - L) in s for (ver, L), s in by.items() if ver == x.version)


ap = argparse.ArgumentParser()
ap.add_argument("flowlint_dir", help="the flowlint release whose view and checks to use (a directory holding flowlint.py)")
ap.add_argument("sources", nargs="+", help="the dataset: CSV or Parquet files, or globs (quoted), as for flowlint.py")
ap.add_argument("--label-col", default="auto", metavar="NAME",
                help="column holding the label: auto (a column named 'label' in any case or spacing), "
                     "a column name, or none (every row 'all')")
ap.add_argument("--ref-label", default=None, help="label the others are compared with (default BENIGN/other/normal, else the largest)")
ap.add_argument("--label-from-file", default=None, metavar="REGEX",
                help="take the label from the file name instead: the first group of REGEX")
ap.add_argument("--label-expr", default=None,
                help="SQL over the raw columns for the label (Liu et al.: 'Attempted' rows as BENIGN)")
ap.add_argument("--encoding", default=None, help="CSV encoding other than UTF-8 (CIC-IDS2017: windows-1252)")
ap.add_argument("--rt-list", default=None, metavar="FILE",
                help="label rows by address instead of a label column: 'red team' when either endpoint "
                     "is in FILE (one address or CIDR per line, or YAML), 'other' otherwise")
ap.add_argument("--rt-key", default=None, metavar="KEY",
                help="with a YAML --rt-list, the key whose list holds the addresses")
ap.add_argument("--dump", default=None,
                help="also write every row's key fields and flags to this parquet file (registration 5, part B)")
ap.add_argument("--memory-limit", default="8GB")
ap.add_argument("--temp-dir", default=None, help="DuckDB spill directory")
ap.add_argument("--hide-addresses", action="store_true",
                help="name hosts and networks by rank only (always on with --rt-list)")
a = ap.parse_args()
sys.path.insert(0, a.flowlint_dir)
import flowlint  # noqa: E402


def load_ext(name):
    """Load a DuckDB extension, installing it (network access) only if it is not there:
    an offline container with the extension preinstalled then works."""
    try:
        con.execute(f"load {name}")
    except duckdb.Error:
        con.execute(f"install {name}; load {name}")

con = duckdb.connect()
con.execute(f"set TimeZone = 'UTC'; set memory_limit = '{a.memory_limit}'; set preserve_insertion_order = false")
if a.temp_dir:
    con.execute(f"set temp_directory = '{a.temp_dir}'")
con.execute("set disabled_optimizers = 'statistics_propagation'")
# Extra read_csv options: the file name (only available with filename = true), and
# an encoding for files that are not UTF-8 (CIC-IDS2017 writes its web-attack labels
# in Windows-1252; read as UTF-8 those 2,180 rows are dropped as errors).
# v4.2: Parquet and JSON readers take filename too (not an encoding).
if a.label_from_file or a.encoding:
    if a.encoding:
        load_ext("encodings")
    orig = flowlint.reader

    def reader_extra(p):
        s = str(p)
        csv = not (s.endswith((".parquet", ".log", ".log.gz")) or "*.parquet" in s)
        opts = (", filename = true" if a.label_from_file else "") + \
               (f", encoding = '{a.encoding}'" if a.encoding and csv else "")
        return orig(p)[:-1] + opts + ")" if opts else orig(p)
    flowlint.reader = reader_extra
cols, mapped = flowlint.build_view(con, a.sources)

if a.rt_list:
    # Looked up once per distinct address. Only counts are printed.
    rt_nets = load_address_list(a.rt_list, a.rt_key)
    label = "case when rs or rd then 'red team' else 'other' end"
elif a.label_from_file:
    label = "regexp_extract(filename, '" + a.label_from_file.replace("'", "''") + "', 1)"
else:
    lc = None
    if a.label_col == "auto":
        lc = next((c for c in cols if c.strip().lower() == "label"), None)
    elif a.label_col != "none":
        lc = a.label_col
    label = f'trim("{lc}"::varchar)' if lc else "'all'"
    if a.label_expr:
        label = a.label_expr

# f with the label, a row id and the raw row hash: the view's own select over raw.
fsql = con.execute("select sql from duckdb_views() where view_name = 'f'").fetchone()[0]
body = fsql[fsql.lower().index(" as select ") + 4:].rstrip().rstrip(";")
i = body.lower().rindex("from raw")
# The red-team label needs f's address columns, so it is set after; the row hash
# leaves out the file name added for --label-from-file (duplicates across files).
rh = "hash(*columns(* exclude (filename)))" if a.label_from_file else "hash(r0)"
lab = "null::varchar" if a.rt_list else label
body = body[:i] + f", {lab} as label, {rh} as rh, row_number() over () as rid from raw r0" + body[i + len("from raw"):]
con.execute("create table t as " + body)
# Empty rows (CIC-IDS2017: 288,602) are not flows: post_processing counts them apart,
# and here they would all be duplicates of each other.
# Without any of those columns (another extractor's feature set) nothing is deleted.
# Rows for which --label-expr gives no label are left out (CRCDDoS2022: numeric
# labels shifted by a spreadsheet round-trip).
if a.label_expr:
    con.execute("delete from t where label is null")
con.execute("""delete from t where src_ip is null and ts is null and fwd_pkts is null
               and (select count(src_ip) + count(ts) + count(fwd_pkts) from t) > 0""")
if a.rt_list:
    ips = [r[0] for r in con.execute("select distinct src_ip from t union select distinct dst_ip from t").fetchall()
           if r[0] is not None]
    con.execute("create table rt (ip varchar, rt boolean)")
    con.executemany("insert into rt values (?, ?)", [(ip, in_list(ip.strip(), rt_nets)) for ip in ips])
    con.execute(f"""update t set label = {label} from
        (select t2.rid, coalesce(s.rt, false) rs, coalesce(d.rt, false) rd from t t2
         left join rt s on s.ip = t2.src_ip left join rt d on d.ip = t2.dst_ip) x where x.rid = t.rid""")

# v4.2: the timeout as D1 takes it, the longest TCP duration another TCP row comes within
# 2 s of (one wrong duration no longer sets the cap and turns the continuation flag off).
con.execute("""create table tcp as
with d as (select duration_us, duration_us - lag(duration_us) over (order by duration_us) gap
           from t where proto = 6 and isfinite(duration_us))  -- v4.2: one NaN would set the cap
select (select count(syn) = 0 or avg((syn = 0)::int) > 0.5 from t where proto = 6) broken,
       coalesce((select max(duration_us) from d where gap <= 2e6), (select max(duration_us) from d)) / 1e6 cap""")
con.execute("""create table fl as
with b as (
  select *, coalesce(fwd_pkts, 0) + coalesce(bwd_pkts, 0) pkts,
         least(src_ip || '#' || src_port, dst_ip || '#' || dst_port) || '|' || greatest(src_ip || '#' || src_port, dst_ip || '#' || dst_port) k
  from t),
w as (
  select *,
    case when proto = 6 and src_ip is not null then
      row_number() over (partition by k, proto = 6 order by ts, pkts desc, duration_us desc, rh) end rn,
    case when proto = 6 and ts is not null then
      lag(duration_us) over (partition by k, proto = 6 order by ts, duration_us desc, rh) end pdur,
    case when proto = 6 and ts is not null then
      lag(ts) over (partition by k, proto = 6 order by ts, duration_us desc, rh) end pts,
    case when proto = 6 and ts is not null then
      lag(ts + duration_us / 1e6) over (partition by k, proto = 6 order by ts, pkts desc, duration_us desc, rh) end pend,
    row_number() over (partition by rh order by rid) dn
  from b)
select label, ts, proto, src_ip, dst_ip, v6, src_port, dst_port, duration_us, pkts,
  pkt_len_max,  -- v4.1: kept for the dump (oversized frames: offload multiples of the MSS or a jumbo MTU)
  coalesce(proto = 6 and src_ip is not null and rn > 1 and pkts <= 4
           and ((select broken from tcp) or syn = 0), false) appendix,
  coalesce(proto = 6 and src_ip is not null and rn > 1 and pkts <= 4
           and ((select broken from tcp) or syn = 0) and ts - pend <= 5, false) appendix_5s,
  coalesce(proto = 6 and (select cap from tcp) >= 10 and src_ip is not null
           and pdur / 1e6 >= 0.98 * (select cap from tcp)
           and ts - pts between (select cap from tcp) - 2 and (select cap from tcp) + 2
           and ((select broken from tcp) or syn = 0), false) continuation,
  coalesce(duration_us = 0 and (isnan(flow_bytes_s) or isnan(flow_pkts_s) or isinf(flow_bytes_s) or isinf(flow_pkts_s)), false) zero_dur_rate,
  dn > 1 duplicate,
  coalesce(proto = 0, false) proto0,
  coalesce(pkt_len_max > 1514, false) oversized,
  coalesce(ts > 1e8 and (abs(coalesce(flow_iat_max, flow_iat_mean) - ts) < 86400
           or abs(coalesce(flow_iat_max, flow_iat_mean) / 1e3 - ts) < 86400
           or abs(coalesce(flow_iat_max, flow_iat_mean) / 1e6 - ts) < 86400), false) iat_ts,
  coalesce(v6 and proto = 6 and coalesce(syn, 0) + coalesce(fin, 0) + coalesce(rst, 0) = 0
           and coalesce(fwd_init_win, 0) <= 0 and coalesce(bwd_init_win, 0) <= 0 and syn is not null, false) v6_zero_flags
from w""")

if a.dump:
    con.execute(f"copy fl to '{a.dump}' (format parquet)")
FLAGS = ["appendix", "appendix_5s", "continuation", "zero_dur_rate", "duplicate", "proto0", "oversized", "v6_zero_flags", "iat_ts"]
# TCP-only artifacts are counted over each label's TCP rows, so that a label without
# TCP (a UDP flood) does not come out at 0% merely for having no TCP.
SCOPE = {"appendix": "proto = 6", "appendix_5s": "proto = 6", "continuation": "proto = 6", "v6_zero_flags": "proto = 6"}
n = con.execute("select count(*) from fl").fetchone()[0]
labels = con.execute("select coalesce(label, '(none)'), count(*) from fl group by 1 order by 2 desc").fetchall()
print(f"rows {n:,}; labels {len(labels)}: " + ", ".join(f"{l} {c:,}" for l, c in labels[:12])
      + (" ..." if len(labels) > 12 else ""))
names = [l for l, _ in labels]
ref = a.ref_label or next((l for l in names if l.strip().lower() in ("benign", "other", "normal")), names[0])
print(f"reference label for risk ratio and difference: {ref}")
# K2: do all-zero TCP flags and windows stand in for IPv6 once addresses are dropped?
z, z6 = con.execute("""select count(*), count(*) filter (where v6) from t
    where proto = 6 and syn is not null and coalesce(syn, 0) + coalesce(fin, 0) + coalesce(rst, 0) = 0
      and coalesce(fwd_init_win, 0) <= 0 and coalesce(bwd_init_win, 0) <= 0""").fetchone()
print(f"TCP rows with all flags and windows zero: {z:,}, of them IPv6 {z6:,}"
      + (f" ({100 * z6 / z:.1f}%)" if z else ""))


def h(ps):
    return -sum(p * math.log2(p) for p in ps if p > 0)


def wilson(k, m, z=1.96):
    if m == 0:
        return float("nan"), float("nan")
    p = k / m
    c = (p + z * z / (2 * m)) / (1 + z * z / m)
    d = z * math.sqrt(p * (1 - p) / m + z * z / (4 * m * m)) / (1 + z * z / m)
    return c - d, c + d


def compare(k1, n1, k0, n0):
    """Flagged share k1/n1 against k0/n0: risk ratio (log-method 95% CI, Haldane-Anscombe
    +0.5 on all four cells only when a cell is zero; +inf when only the comparison share
    is 0, 1 when both are), risk difference in points (Newcombe's hybrid score 95% CI),
    and rule 1 "clearly differs": ratio >= 2 or <= 0.5 and |difference| >= 1 point."""
    if n1 == 0 or n0 == 0:  # one group holds every row: nothing to compare against
        return "no comparison group"
    p1, p0 = k1 / n1, k0 / n0
    if p0 > 0:
        rr = p1 / p0
    else:
        rr = math.inf if p1 > 0 else 1.0
    a_, b_, c_, d_ = k1, n1 - k1, k0, n0 - k0
    if min(a_, b_, c_, d_) == 0:
        a_, b_, c_, d_ = a_ + 0.5, b_ + 0.5, c_ + 0.5, d_ + 0.5
    g = (a_ / (a_ + b_)) / (c_ / (c_ + d_))
    se = math.sqrt(1 / a_ - 1 / (a_ + b_) + 1 / c_ - 1 / (c_ + d_))
    l1, u1 = wilson(k1, n1)
    l0, u0 = wilson(k0, n0)
    d = p1 - p0
    lo = d - math.sqrt((p1 - l1) ** 2 + (u0 - p0) ** 2)
    hi = d + math.sqrt((u1 - p1) ** 2 + (p0 - l0) ** 2)
    material = (rr >= 2 or rr <= 0.5) and abs(d) >= 0.01
    rrs = "inf" if rr == math.inf else f"{rr:.2f}"
    return (f"{rrs} [{g * math.exp(-1.96 * se):.2f}, {g * math.exp(1.96 * se):.2f}], "
            f"{100 * d:+.2f} [{100 * lo:+.2f}, {100 * hi:+.2f}]" + ("  CLEARLY DIFFERS" if material else ""))


# Hosts and networks: an artifact of the capturing or sending host (oversized frames above
# all) follows addresses whatever the label. Each source and destination host, and
# each IPv4 /24 and IPv6 /64, with >= 1,000 rows in scope is held against all
# other rows with rule 1. Most captures are expected to show nothing; that is a
# result too. Addresses are printed only for public datasets.
hide = a.hide_addresses or bool(a.rt_list)
load_ext("inet")
KEYS = [("source host", "src_ip"), ("destination host", "dst_ip"),
        ("source network", "host(network(try_cast(src_ip || case when v6 then '/64' else '/24' end as inet)))"),
        ("destination network", "host(network(try_cast(dst_ip || case when v6 then '/64' else '/24' end as inet)))")]


def by_address(fg, scope, tot, n):
    if not tot or not con.execute(f"select count(src_ip) from fl where {scope}").fetchone()[0]:
        return
    for name, key in KEYS:
        rows = con.execute(f"""select {key} a, count(*) m, count(*) filter (where {fg}) k from fl
                               where {scope} and {key} is not null group by 1 having count(*) >= 1000
                               order by k desc, m desc""").fetchall()
        hits = [(ad, m, k) for ad, m, k in rows if "CLEARLY DIFFERS" in compare(k, m, tot - k, n - m)]
        up = sum(1 for _, m, k in hits if k / m > (tot - k) / (n - m))
        print(f"  by {name}: {len(rows):,} with >= 1,000 rows; clearly differ: {up} more, {len(hits) - up} less")
        for i, (ad, m, k) in enumerate(rows[:3], 1):
            lab = f"#{i}" if hide else str(ad)
            print(f"    {lab:<24} {m:>11,} rows {k:>9,} flagged ({100 * k / m:6.2f}%, {100 * k / tot:5.1f}% of flagged)"
                  f"  vs rest {compare(k, m, tot - k, n - m)}")


for fg in FLAGS:
    scope = SCOPE.get(fg, "true")
    rows = con.execute(f"""select coalesce(label, '(none)') l, count(*) n, count(*) filter (where {fg}) k
                           from fl where {scope} group by 1 order by n desc""").fetchall()
    if not rows:
        print(f"\n{fg}: no rows in scope ({scope})")
        continue
    n = sum(r[1] for r in rows)
    tot = sum(r[2] for r in rows)
    # Mutual information between flag and label, and both uncertainty coefficients:
    # U(flag|label) = MI/H(flag), how far the label decides whether a row is an artifact
    # (robust for rare flags); U(label|flag) = MI/H(label), what the flag tells about the label.
    h_flag, h_lab = h([tot / n, 1 - tot / n]), h([nl / n for _, nl, _ in rows])
    h_flag_given = sum(nl / n * h([kl / nl, 1 - kl / nl]) for _, nl, kl in rows if nl)
    mi = h_flag - h_flag_given
    mi = mi if mi > 0 else 0.0  # float rounding can leave -0 or a tiny negative
    # A flag that never fires (or a single label) has zero entropy: the coefficients
    # are undefined and reported as n/a, not 0 (nothing was tested).
    uf = f"{mi / h_flag:.3f}" if h_flag else "n/a (flag absent)"
    ul = f"{mi / h_lab:.3f}" if h_lab and h_flag else "n/a"
    print(f"\n{fg}{' (over TCP rows)' if fg in SCOPE else ''}: {tot:,} of {n:,} rows ({100 * tot / n:.2f}%); MI {mi:.4f} bits, "
          f"U(flag|label) {uf}, U(label|flag) {ul}")
    r0 = next(((nl, kl) for l, nl, kl in rows if l == ref), None)
    print(f"  {'label':<30} {'rows':>11} {'flagged':>9} {'share':>7} {'of flagged':>10} {'of all':>7}"
          f"  {'vs ' + ref[:12] + ': RR, RD (points)':>44}  {'vs rest: RR, RD (points)':>44}")
    for l, nl, kl in rows:
        mix = f"{100 * kl / tot:9.1f}%" if tot else f"{'-':>10}"
        vs_ref = compare(kl, nl, r0[1], r0[0]) if r0 and l != ref and nl >= 1000 else ""
        vs_rest = compare(kl, nl, tot - kl, n - nl) if nl >= 1000 and n - nl > 0 else ""
        print(f"  {l[:30]:<30} {nl:>11,} {kl:>9,} {100 * kl / nl:6.2f}% {mix} {100 * nl / n:6.1f}%"
              f"  {vs_ref:>44}  {vs_rest:>44}")
    # Attack concentration: P(attack | flagged) vs P(attack | unflagged), attack =
    # every label other than the reference.
    att_f = sum(kl for l, _, kl in rows if l != ref)
    att_u = sum(nl - kl for l, nl, kl in rows if l != ref)
    if tot and n - tot:
        print(f"  not-{ref[:12]} among flagged {100 * att_f / tot:.1f}%, among unflagged {100 * att_u / (n - tot):.1f}%")
    # Do flagged rows cluster at the full hour (hourly capture files)? Minutes 59, 0
    # and 1 hold 5% of an hour; compare flagged rows with all rows.
    edge = con.execute(f"""select avg((minute(to_timestamp(ts)) in (59, 0, 1))::int) filter (where {fg}),
                                  avg((minute(to_timestamp(ts)) in (59, 0, 1))::int)
                           from fl where ts is not null and {scope}""").fetchone()
    if edge[0] is not None:
        print(f"  starting in minutes :59-:01 of an hour: flagged {100 * edge[0]:.1f}%, all rows in scope {100 * edge[1]:.1f}% (even spread 5.0%)")
    by_address(fg, scope, tot, n)
