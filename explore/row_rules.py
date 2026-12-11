"""Exploratory: one generic check for rows that no traffic can produce.

    row_rules.py NAME GLOB

Every flow row must satisfy some arithmetic, whichever extractor wrote it. The
columns are found by name, with no knowledge of the extractor:

- statistics groups: columns whose names differ only in min, max, mean (avg)
  or std (Fwd Packet Length Min/Max/Mean/Std, fwd_pkts_payload.min/.max/.avg,
  src2dst_min_ps/...). In each group min <= mean <= max, std >= 0, and a sample
  standard deviation is at most range / sqrt(2) (two values; more values only
  lower the bound), so it is 0 when min = max; this bound allows for values
  rounded to three significant figures;
- sizes and counts (lengths, bytes, packets, headers; not windows, rates, times,
  differences or shape statistics) are never negative, and never 2^60 or more (an
  unsigned subtraction that wrapped around);
- a TCP packet is at least 40 IP bytes (20 + 20), 54 as an Ethernet frame. When
  most TCP rows' smallest packet is 40 to 66 bytes (so lengths are IP or frame
  bytes; with payload lengths most are 0, from the handshake), a TCP row whose
  smallest packet is under the minimum is impossible: 54 if a 1514-byte packet
  appears (frames), 40 otherwise. The unit is not decided by the share of zeros,
  which the fault itself raises;
- forward plus backward packets equal the total, where all three are written.

A small tolerance allows for rounded values in released files. Prints each
violated rule with counts and an example row, and a verdict: fire if any rule
is violated, clean if rules could be applied and none was, n/a if none could.
"""
import re
import sys

import duckdb

name, src = sys.argv[1:3]
con = duckdb.connect()
con.execute("set memory_limit='16GB'")
rd = (f"read_parquet('{src}', union_by_name=true)" if src.endswith('.parquet')
      else f"read_csv('{src}', union_by_name=true, sample_size=20000, ignore_errors=true, strict_mode=false)")
con.execute(f"create view raw as select * from {rd}")
desc = con.execute("describe raw").fetchall()
q = lambda c: '"' + c.replace('"', '""') + '"'
num = {c for c, ty, *_ in desc if re.match(r'(BIG|SMALL|TINY|U)?INT|DOUBLE|FLOAT|DECIMAL|HUGEINT', ty)}
# Files with mixed layouts read as text: a text column whose values are numbers counts as one.
txt = [c for c, ty, *_ in desc if ty == "VARCHAR"]
if txt:
    got = con.execute("select " + ", ".join(f"count({q(c)}), count(try_cast({q(c)} as double))" for c in txt)
                      + " from (select * from raw limit 200000)").fetchone()
    num |= {c for c, n, k in zip(txt, got[::2], got[1::2]) if n and k >= 0.99 * n}
con.execute("create view t as select " + ", ".join(
    f"try_cast({q(c)} as double) as {q(c)}" if c in num and ty == "VARCHAR" else q(c) for c, ty, *_ in desc) + " from raw")
cols = [c for c, *_ in desc]


def toks(c):
    return [x for x in re.split(r"[^a-z0-9]+", c.lower()) if x]


def squash(c):
    return re.sub(r"[^a-z0-9]", "", c.lower())


STAT = {"min": "min", "max": "max", "mean": "mean", "avg": "mean", "std": "std"}
groups = {}
for c in cols:
    if c not in num:
        continue
    t = toks(c)
    s = [x for x in t if x in STAT]
    if len(s) != 1:
        continue
    key = tuple(x for x in t if x not in STAT)
    # CICFlowMeter's min_seg_size_forward (Fwd Seg Size Min) is the smallest TCP
    # header, while Fwd Seg Size Avg is the mean payload: one stem, two quantities.
    if "seg" in key:
        continue
    groups.setdefault(key, {})[STAT[s[0]]] = c

TOL = "(1e-6 + 1e-6 * greatest(abs({a}), abs({b})))"
FIN = "isfinite({a}) and isfinite({b}) and "  # NaN orders above every number
rules = []  # (description, condition, columns shown)
for key, g in sorted(groups.items()):
    lo, hi, mu, sd = (g.get(k) for k in ("min", "max", "mean", "std"))
    label = " ".join(key)
    if lo and hi:
        rules.append((f"{label}: min > max", FIN.format(a=q(lo), b=q(hi)) + f"{q(lo)} - {q(hi)} > " + TOL.format(a=q(lo), b=q(hi)), [lo, hi]))
    if lo and mu:
        rules.append((f"{label}: mean < min", FIN.format(a=q(lo), b=q(mu)) + f"{q(lo)} - {q(mu)} > " + TOL.format(a=q(lo), b=q(mu)), [lo, mu]))
    if hi and mu:
        rules.append((f"{label}: mean > max", FIN.format(a=q(mu), b=q(hi)) + f"{q(mu)} - {q(hi)} > " + TOL.format(a=q(mu), b=q(hi)), [mu, hi]))
    if sd:
        rules.append((f"{label}: std < 0", f"{q(sd)} < -1e-9", [sd]))
    if sd and lo and hi:
        # Released files often hold numbers rounded to three significant figures (H7):
        # each of the three values may be off by half a unit in the third figure.
        rules.append((f"{label}: std > range/sqrt(2)",
                      f"isfinite({q(sd)}) and isfinite({q(hi)}) and isfinite({q(lo)}) and {q(sd)} - ({q(hi)} - {q(lo)}) * 0.70711 > 1e-6 + 0.005 * (abs({q(sd)}) + abs({q(hi)}) + abs({q(lo)}))",
                      [lo, hi, sd]))

SIZE = {"len", "length", "bytes", "byts", "pkts", "packets", "packet", "pkt", "header", "hdr", "size", "count",
        "cnt", "seg", "payload", "ps"}
NOTSIZE = {"win", "window", "rate", "s", "ratio", "iat", "piat", "time", "duration", "dur", "active", "idle", "ts",
           "timestamp", "port", "proto", "protocol", "label", "id", "avg", "mean", "std", "var", "variance", "ms", "sec",
           "second", "seconds", "per", "delta", "skewness", "skew", "kurtosis", "cov", "mode"}
for c in cols:
    tk = set(toks(c))
    if c in num and tk & SIZE and not tk & NOTSIZE:
        rules.append((f"{c}: negative", f"{q(c)} < 0", [c]))
        rules.append((f"{c}: 2^60 or more (wrapped around)", f"isfinite({q(c)}) and {q(c)} >= 1.152921504606847e18", [c]))

# Smallest packet of TCP rows (IP or frame bytes) under the 40-byte minimum.
pcol = next((c for c in cols if squash(c) in ("protocol", "proto", "ipprot")), None)
minlen = next((c for c in cols if c in num and squash(c) in (
    "packetlengthmin", "minpacketlength", "pktlenmin", "fmlenmin", "bidirectionalminps")), None)
tcp = None
if pcol:
    tcp = f"""coalesce(try_cast({q(pcol)} as double) = 6, lower({q(pcol)}::varchar) = 'tcp')"""
if tcp and minlen:
    n, hdr = con.execute(f"select count(*), count(*) filter (where {q(minlen)} between 40 and 66) from t where {tcp}").fetchone()
    if n and hdr / n >= 0.5:
        maxlen = next((c for c in cols if c in num and squash(c) in (
            "packetlengthmax", "maxpacketlength", "pktlenmax", "fmlenmax", "bidirectionalmaxps")), None)
        frames = maxlen and con.execute(f"select count(*) from t where {q(maxlen)} = 1514").fetchone()[0] > 0
        floor = 54 if frames else 40
        rules.append((f"{minlen}: TCP packet under {floor} bytes ({'frame' if frames else 'IP'} lengths)",
                      f"{tcp} and {q(minlen)} < {floor}", [pcol, minlen]))
    else:
        print(f"  {minlen}: {hdr} of {n} TCP rows have a smallest packet of 40-66 bytes: payload lengths, rule not applied")

# Forward + backward packets = total.
fw = next((c for c in cols if c in num and squash(c) in (
    "totalfwdpackets", "totfwdpkts", "fwdpktcnt", "fwdpktstot", "fmorigpkts", "src2dstpackets", "fwdpacketscount")), None)
bw = next((c for c in cols if c in num and squash(c) in (
    "totalbackwardpackets", "totalbwdpackets", "totbwdpkts", "bwdpktcnt", "bwdpktstot", "fmresppkts", "dst2srcpackets",
    "bwdpacketscount")), None)
tot = next((c for c in cols if c in num and squash(c) in (
    "totalpackets", "totpkts", "flowpktstot", "bidirectionalpackets", "packetscount", "pktcnt")), None)
if fw and bw and tot:
    rules.append((f"{fw} + {bw} != {tot}", f"{q(fw)} + {q(bw)} <> {q(tot)}", [fw, bw, tot]))

if not rules:
    print(f"{name}: n/a (no columns the rules apply to)")
    sys.exit()
n = con.execute("select count(*) from t").fetchone()[0]
counts = con.execute("select " + ", ".join(f"count(*) filter (where {cond})" for _, cond, _ in rules) + " from t").fetchone()
print(f"{name}: {n} rows, {len(rules)} rules over {len(groups)} statistics groups")
bad = 0
for (desc_, cond, show), k in zip(rules, counts):
    if k:
        bad += 1
        ex = con.execute(f"select {', '.join(q(c) for c in show)} from t where {cond} limit 1").fetchone()
        print(f"  {desc_}: {k} rows ({100 * k / n:.3g}%), e.g. {dict(zip(show, ex))}")
print(f"  verdict: {'fire' if bad else 'clean'}")
