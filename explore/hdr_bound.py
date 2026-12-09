"""Exploratory: header lengths no packet can have.

    hdr_bound.py NAME SOURCE...

A forward or backward header length (the sum over a direction's packets) is
impossible when it is negative, when it is not zero on a direction with no
packets, or, on IPv4 rows, when it averages more than 150 bytes a packet: an
IPv4 header is at most 60 bytes, a TCP header 60, Ethernet 14 and two VLAN tags
8, whatever an extractor counts as the header. IPv6 rows are tested for the
sign only, since extension headers have no upper bound.

For each impossible row the script also asks whether the value is a flow
address read as a signed 32-bit integer: total = a * address + r, with
1 <= a <= packets and the remaining packets averaging -1 to 60 bytes. Rows
with -1 for every packet are counted apart. Both are the fingerprint found in
CIC-DDoS2019 (Fwd Header Length per packet equal to
192.168.50.4 as an int32, mixed with 8 and -1). And it compares labels: rows
whose header carries the victim's address carry the label with it, and
dropping the address columns does not remove it.

Columns come from flowlint's own mapping (flowlint.build_view), so every
lineage flowlint reads is covered; without a header-length column the input
is n/a.

Predictions, committed before the run (exploratory, not registered on OSF):
  - CIC-DDoS2019, both days: forward negatives on at least 1 M rows a day; at
    least 80% of the negative forward rows address-shaped or -1 a packet; more
    than 99% of the impossible rows are attacks. Over-bound rows and the
    backward direction: no prediction.
  - CIC-IDS2017 as released: negative forward rows in the tens (35 by an
    earlier count), at most a few address-shaped (the fit is loose enough to
    match by chance); over-bound rows below 0.01%.
  - CSE-CIC-IDS2018 (V3 as well): no prediction; if it fires, the share that
    is address-shaped says whether it is the CIC-DDoS2019 build.
  - Re-extractions with later CICFlowMeter builds (Engelen et al., Liu et al.,
    LycoS, BCCC), V4 (CIPMAIDS2023), the Java build of InSDN, the Python port
    (CRCDDoS2022), the LSPR fork, TRUSTLab, zeek-flowmeter and my own test
    captures: clean.
  - CIC-IoT2023 and Zeek conn logs: n/a (no per-direction header length).
Seen while writing the script: the first 50,000 rows of CIC-DDoS2019 LDAP.csv
(5,659 impossible rows, all NETBIOS-labelled attacks; 845 address-shaped, 1,329
at -1 a packet) and the first 20,000 of a CIC-IDS2017 day (5 forward and 2
backward negatives, all benign, one address-shaped).
"""
import pathlib
import sys

import duckdb

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import flowlint  # noqa: E402  the repository root

BOUND = 150  # bytes a packet, IPv4 rows
HDR = {"fwd": ["fwd header length", "fwd header len", "fwd header bytes", "fwd_header_size_tot",
        "fwd_total_header_bytes"],
       "bwd": ["bwd header length", "bwd header len", "bwd header bytes", "bwd_header_size_tot",
        "bwd_total_header_bytes"]}
LABEL = ["label", "attack_cat", "attack", "class"]


def main():
    name, sources = sys.argv[1], sys.argv[2:]
    con = duckdb.connect()
    con.execute("set TimeZone = 'UTC'")
    con.execute("set memory_limit = '16GB'")
    con.execute("set preserve_insertion_order = false")
    con.execute("set disabled_optimizers = 'statistics_propagation'")
    cols, mapped = flowlint.build_view(con, sources)
    by = {flowlint.squash(c): c for c in cols}
    pick = lambda cands: next((by[flowlint.squash(c)] for c in cands if flowlint.squash(c) in by), None)
    hdr = {d: pick(c) for d, c in HDR.items()}
    lab = pick(LABEL)
    print(f"dataset: {name}\nlineage: {flowlint.lineage(cols)}\nheader:  {hdr}\nlabel:   {lab}")
    if not any(hdr.values()):
        print("verdict: n/a (no header-length column)"); return
    num = lambda c: f'try_cast(trim("{c}"::varchar) as double)' if c else "null::double"
    ip = lambda c: (f"(try_cast(split_part({c},'.',1) as bigint)*16777216 + try_cast(split_part({c},'.',2) as bigint)*65536"
                    f" + try_cast(split_part({c},'.',3) as bigint)*256 + try_cast(split_part({c},'.',4) as bigint))")
    s32 = lambda x: f"(case when {x} >= 2147483648 then {x} - 4294967296 else {x} end)"
    pkts = {"fwd": mapped.get("fwd_pkts"), "bwd": mapped.get("bwd_pkts")}
    # one row per flow and direction
    parts = []
    for d in ("fwd", "bwd"):
        if not hdr[d]:
            continue
        parts.append(f"""select '{d}' dir, {num(hdr[d])} h, {num(pkts[d])} n,
            "{mapped['src_ip']}"::varchar like '%:%' v6,
            {s32(ip(f'trim("{mapped["src_ip"]}"::varchar)'))} sa, {s32(ip(f'trim("{mapped["dst_ip"]}"::varchar)'))} da,
            {f'upper(trim("{lab}"::varchar))' if lab else 'null::varchar'} label from raw"""
                     if "src_ip" in mapped and "dst_ip" in mapped else
                     f"""select '{d}' dir, {num(hdr[d])} h, {num(pkts[d])} n, false v6, null::bigint sa, null::bigint da,
            {f'upper(trim("{lab}"::varchar))' if lab else 'null::varchar'} label from raw""")
    con.execute("create temp table x as " + " union all ".join(parts))
    con.execute(f"""create temp table b as select *,
        case when h < 0 then 'negative'
             when n = 0 and h <> 0 then 'no packets'  -- v4.2: a missing packet count is not 0
             when not v6 and n > 0 and h / n > {BOUND} then 'over {BOUND}/pkt' end k
        from x where isfinite(h)""")
    fit = lambda a: (f"({a} is not null and {a} <> 0 and round(h / {a}) between 1 and n"
                     f" and h - round(h / {a}) * {a} between -(n - round(h / {a})) and 60 * (n - round(h / {a})))")
    benign = "label in ('BENIGN', 'NORMAL', '0', 'BENIGNTRAFFIC', 'BENIGN_TRAFFIC')"
    tot = con.execute(f"select count(*), count(*) filter (where {benign}) from b where dir = 'fwd' or {not hdr['fwd']}").fetchone()
    print(f"rows: {tot[0]}  benign: {tot[1]}")
    bad = 0
    for d, k, cnt, dst_fit, src_fit, m1, ben in con.execute(f"""select dir, k, count(*),
            count(*) filter (where {fit('da')}), count(*) filter (where {fit('sa')}),
            count(*) filter (where h = -n), count(*) filter (where {benign})
            from b where k is not null group by all order by 1, 2""").fetchall():
        bad += cnt
        print(f"  {d} {k:<14} {cnt:>10} rows; address-shaped: dst {dst_fit} ({dst_fit / cnt:.1%}), src {src_fit};"
              f" -1 a packet: {m1}; benign {ben}" + (f" ({ben / tot[1]:.3%} of benign rows)" if tot[1] else ""))
    if lab and bad:
        print("  labels of impossible rows:", con.execute("""select label, count(*) from b where k is not null
            group by 1 order by 2 desc limit 6""").fetchall())
        print("  top values (dir, h/n):", con.execute("""select dir, round(h / nullif(n, 0), 1) v, count(*) from b where k is not null
            group by all order by 3 desc limit 6""").fetchall())
    print(f"verdict: {'fire' if bad else 'clean'} ({bad} impossible row-directions)")


if __name__ == "__main__":
    main()
