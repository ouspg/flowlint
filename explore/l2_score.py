"""Score the registered level-2 run (osf.io/qtynj) from l2flags.py outputs.

Usage: l2_score.py DIR   (DIR holds <dataset>.txt as written by l2conf.sh)
Rules as registered: Rule 1 = ratio >= 2 or <= 0.5 and >= 1 point apart (a 0%
side counts when the other is >= 1%); Rule 2 = attack share among flagged rows
>= 5 points above that among unflagged rows; labels/hosts < 1,000 rows not judged.
"""
import re
import sys
from pathlib import Path

HEAD = re.compile(r"^(\w+)( \(over TCP rows\))?: ([\d,]+) of ([\d,]+) rows")
LAB = re.compile(r"^  (.{30}) +([\d,]+) +([\d,]+) +[\d.]+% ")
CONC = re.compile(r"^  not-.* among flagged ([\d.]+)%, among unflagged ([\d.]+)%")
BY = re.compile(r"^  by (source host|destination host|source network|destination network):")
ZERO = re.compile(r"^TCP rows with all flags and windows zero: ([\d,]+), of them IPv6 ([\d,]+)")
num = lambda s: int(s.replace(",", ""))


def rule1(p, q):
    return abs(p - q) >= 0.01 and (p >= 2 * q or p <= q / 2)


def parse(path):
    d = {"flags": {}, "zero": None}
    cur = None
    by = None
    for line in path.read_text().splitlines():
        if m := ZERO.match(line):
            d["zero"] = (num(m[1]), num(m[2]))
        elif m := HEAD.match(line):
            cur = {"K": num(m[3]), "N": num(m[4]), "labels": {}, "conc": None, "hosts": {}}
            d["flags"][m[1]] = cur
            by = None
        elif cur is None:
            continue
        elif m := BY.match(line):
            by = m[1]
        elif by and line.startswith("    "):
            if by not in cur["hosts"]:  # first listed = most flagged rows
                cur["hosts"][by] = "CLEARLY DIFFERS" in line
        elif m := CONC.match(line):
            cur["conc"] = (float(m[1]), float(m[2]))
        elif (m := LAB.match(line)) and by is None:
            cur["labels"][m[1].strip()] = (num(m[2]), num(m[3]))
    return d


def g(f):
    """G for one flag: some label with >= 1,000 rows clearly differs from the rest."""
    K, N = f["K"], f["N"]
    hits = []
    for l, (n, k) in f["labels"].items():
        if n >= 1000 and N - n > 0 and rule1(k / n, (K - k) / (N - n)):
            hits.append(f"{l} {100 * k / n:.1f}% vs {100 * (K - k) / (N - n):.1f}%")
    return hits


def share(f, label):
    n, k = f["labels"][label]
    return k / n, n


out = Path(sys.argv[1])
D = {p.stem: parse(p) for p in sorted(out.glob("*.txt"))}
CONF = ["cse-cic-ids2018", "cicddos2019", "insdn", "cipmaids2023-1", "crcddos2022",
        "liu-cicids2017", "liu-cseids2018"]
BENIGN = {"cse-cic-ids2018": "Benign", "cicddos2019": "BENIGN", "insdn": "Normal",
          "cipmaids2023-1": "normal", "crcddos2022": "Normal", "liu-cicids2017": "BENIGN",
          "liu-cseids2018": "BENIGN"}

print("== G (flags marking >= 1,000 rows)")
pairs = held = held_noapp = pairs_noapp = 0
for ds in CONF:
    for fl in ["appendix", "zero_dur_rate", "duplicate", "oversized"]:
        f = D[ds]["flags"][fl]
        if f["K"] < 1000:
            print(f"  {ds:16} {fl:14} {f['K']:>10,} flagged: not judged")
            continue
        hits = g(f)
        pairs += 1
        held += bool(hits)
        if fl != "appendix":
            pairs_noapp += 1
            held_noapp += bool(hits)
        print(f"  {ds:16} {fl:14} {f['K']:>10,} flagged: {'HOLDS' if hits else 'fails'}  "
              + "; ".join(hits[:3]) + (" ..." if len(hits) > 3 else ""))
print(f"  G holds in {held} of {pairs} pairs -> overall hypothesis "
      f"{'SUPPORTED' if held > pairs / 2 else 'refuted'}")
print(f"  sensitivity, without appendix: {held_noapp} of {pairs_noapp}")

print("\n== H1 (not evaluated: K1 missed; shown for reference)")
BF = {"cse-cic-ids2018": ["FTP-BruteForce", "SSH-Bruteforce"], "insdn": ["BFA"],
      "cipmaids2023-1": ["FTPPatator", "SSHPatator"]}
for ds, labs in BF.items():
    f = D[ds]["flags"]["appendix"]
    pb, _ = share(f, BENIGN[ds])
    elig = f["K"] >= 1000 and f["K"] / f["N"] >= 0.01
    s = ", ".join(f"{l} {100 * share(f, l)[0]:.1f}% (n={share(f, l)[1]:,})" for l in labs if l in f["labels"])
    print(f"  {ds:16} appendix {100 * f['K'] / f['N']:.1f}% of TCP rows{'' if elig else ' (below 1%)'}; "
          f"benign {100 * pb:.1f}%; {s}")

for h, fl in [("H2", "duplicate"), ("H3", "zero_dur_rate")]:
    print(f"\n== {h} ({fl}, Rule 2)")
    for ds in ["cse-cic-ids2018", "cicddos2019"]:
        c = D[ds]["flags"][fl]["conc"]
        print(f"  {ds:16} attacks among flagged {c[0]:.1f}%, unflagged {c[1]:.1f}%: "
              f"{'HOLDS' if c[0] - c[1] >= 5 else 'fails'}")

print("\n== H4 (oversized, Liu CIC-IDS2017)")
f = D["liu-cicids2017"]["flags"]["oversized"]
pb, _ = share(f, "BENIGN")
ok = True
for l, up in [("DoS Hulk", 1), ("DDoS", 1), ("DoS GoldenEye", 1), ("Portscan", 0)]:
    p, n = share(f, l)
    good = rule1(p, pb) and ((p > pb) == bool(up))
    ok &= good
    print(f"  {l:14} {100 * p:5.1f}% vs BENIGN {100 * pb:.1f}%: {'hit' if good else 'MISS'}")
print(f"  H4 {'SUPPORTED' if ok else 'refuted'}")

print("\n== H5 (oversized follows hosts: top host/network by flagged rows)")
for ds in CONF:
    f = D[ds]["flags"]["oversized"]
    if f["K"] < 1000:
        print(f"  {ds:16} oversized {f['K']:,}: not judged")
        continue
    hs = f["hosts"]
    if not hs:
        print(f"  {ds:16} no address columns")
        continue
    print(f"  {ds:16} {'HOLDS' if any(hs.values()) else 'fails'}  " + ", ".join(f"{k}: {'differs' if v else '-'}" for k, v in hs.items()))

print("\n== K2 (LSPR)")
for ds in ["K2-lspr23", "K2-lspr24"]:
    z, z6 = D[ds]["zero"]
    f = D[ds]["flags"]["v6_zero_flags"]
    p1, _ = share(f, "1")
    p0, _ = share(f, "0")
    print(f"  {ds}: all-zero TCP rows {z:,}, IPv6 {100 * z6 / z if z else 0:.1f}% (a: {'hit' if z and z6 / z >= 0.99 else 'MISS'}); "
          f"v6_zero_flags label 1 {100 * p1:.2f}% vs 0 {100 * p0:.2f}% (b: {'hit' if rule1(p1, p0) else 'MISS'})")
