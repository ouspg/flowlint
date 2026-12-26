#!/usr/bin/env python3
"""flowlint: report known CICFlowMeter extraction artefacts in a flow dataset.

    flowlint.py FILE_OR_GLOB [FILE_OR_GLOB ...] [--name NAME] [--json]

Reads CSV (optionally gzipped), Parquet or Zeek JSON logs (*.log, *.log.gz) with
DuckDB, maps the columns of the CICFlowMeter lineages (original, Engelen, Huang,
LSPR, CIC-IDS2017's space-prefixed names) onto one normalised view `f`, then runs
every checks/*.sql against it, checks_zeek/*.sql against Zeek conn logs, and
checks_generic/ against any input. Each check returns rows of
(check, verdict, affected, total, detail) with verdict fire, info, clean or n/a;
a check whose columns are missing reports n/a.
"""
import os
import argparse
import importlib.util
import glob
import gzip
import json
import pathlib
import re
import sys

import duckdb

HERE = pathlib.Path(__file__).resolve().parent

# Normalised name -> candidate source names, compared after lowercasing and
# stripping spaces, underscores, dots and slashes.
COLUMNS = {
    "flow_id": ["flow id", "flowid"],
    "src_ip": ["src addr", "src ip", "source ip", "srcip", "src_ip", "id.orig_h"],
    "dst_ip": ["dst addr", "dst ip", "destination ip", "dstip", "dst_ip", "id.resp_h"],
    "src_port": ["src port", "source port", "srcport", "src_port", "id.orig_p"],
    "dst_port": ["dst port", "destination port", "dstport", "dst_port", "id.resp_p"],
    "proto": ["ip prot", "protocol", "proto"],
    "ts_raw": ["timestamp", "mtimestampstart", "ts"],
    "duration_us": ["flow duration"],
    "duration_s": ["duration"],
    "fwd_pkts": ["fwd pkt cnt", "total fwd packet", "total fwd packets", "tot fwd pkts", "fwd packets count", "fwd_pkts_tot"],
    "bwd_pkts": ["bwd pkt cnt", "total bwd packets", "total backward packets", "tot bwd pkts", "bwd packets count", "bwd_pkts_tot"],
    "syn": ["flag syn", "syn flag count", "syn flag cnt", "syn flag counts", "flow_syn_flag_count"],
    "fin": ["flag fin", "fin flag count", "fin flag cnt", "fin flag counts", "flow_fin_flag_count"],
    "rst": ["flag rst", "rst flag count", "rst flag cnt", "rst flag counts", "flow_rst_flag_count"],
    # E14: the flag-count headers against the per-direction PSH and URG columns
    "psh": ["flag psh", "psh flag count", "psh flag cnt", "psh flag counts", "flow_psh_flag_count"],
    "cwr": ["flag cwr", "cwe flag count", "cwe flag cnt", "cwr flag count", "cwr flag cnt", "cwr flag counts",
            "flow_cwr_flag_count"],
    "fwd_psh": ["fwd psh flags", "fwd psh flag", "fwd psh flag count", "fwd_psh_flag_count"],
    "fwd_urg": ["fwd urg flags", "fwd urg flag", "fwd urg flag count", "fwd_urg_flag_count"],
    "fwd_init_win": ["fwd tcp init win bytes", "fwd init win bytes", "init_win_bytes_forward", "init fwd win byts", "fwd_init_window_size"],
    "bwd_init_win": ["bwd tcp init win bytes", "bwd init win bytes", "init_win_bytes_backward", "init bwd win byts", "bwd_init_window_size"],
    "pkt_len_max": ["packet length max", "max packet length", "pkt len max", "flow_pkts_payload.max"],
    "pkt_len_min": ["packet length min", "min packet length", "pkt len min", "flow_pkts_payload.min"],
    "fwd_hdr_len": ["fwd header length", "fwd header len", "fwd header bytes", "fwd_header_size_tot",
                    "fwd_total_header_bytes"],  # v4.2: NTLFlowLyzer's name
    "bwd_hdr_len": ["bwd header length", "bwd header len", "bwd header bytes", "bwd_header_size_tot",
                    "bwd_total_header_bytes"],  # v4.2: for E13
    "flow_iat_mean": ["iat mean", "flow iat mean", "flow_iat.avg", "packets_iat_mean"],
    "flow_iat_max": ["iat max", "flow iat max", "packets_iat_max"],
    "flow_iat_min": ["iat min", "flow iat min", "packets_iat_min"],
    # F6 only (after v4.2): flow_iat_max plus NTLFlowLyzer's packet_IAT_max (the BCCC releases'
    # name), kept apart so that the registered checks reading flow_iat_max see what they saw.
    "pkt_iat_max": ["iat max", "flow iat max", "packets_iat_max", "packet_iat_max"],
    "source_file": ["source file", "source_file", "src file", "file"],
    "flow_bytes_s": ["bytes per s", "flow bytes/s", "flow byts/s", "payload_bytes_per_second"],
    "flow_pkts_s": ["pkt per s", "flow packets/s", "flow pkts/s", "flow_pkts_per_sec"],
    "idle_min": ["idle min"],
    "active_max": ["active max"],
}


def squash(name):
    return re.sub(r"[\s_./]", "", name.strip().lower())


def typed_reader(path):
    """As the generic checks read their input: column types sniffed, not all text."""
    p = str(path)
    if p.endswith(".parquet") or "*.parquet" in p:
        return f"read_parquet('{p}', union_by_name = true)"
    if p.endswith(".log") or p.endswith(".log.gz"):
        return f"read_json('{p}', format = 'newline_delimited', union_by_name = true)"
    # strict_mode off and null_padding: CSE-CIC-IDS2018's Tuesday file mixes line endings.
    return (f"read_csv('{p}', union_by_name = true, sample_size = 20000, ignore_errors = true, "
            f"null_padding = true, strict_mode = false)")


def reader(path):
    p = str(path)
    if p.endswith(".parquet") or "*.parquet" in p:
        return f"read_parquet('{p}', union_by_name = true)"
    # v4.2: Zeek JSON logs as typed_reader reads them, so that a conn.log given directly reaches the Zeek checks
    # (read as CSV, each JSON line was one text column and the Zeek branch was never taken).
    if p.endswith(".log") or p.endswith(".log.gz"):
        return f"read_json('{p}', format = 'newline_delimited', union_by_name = true)"
    return (f"read_csv('{p}', union_by_name = true, all_varchar = true, "
            f"ignore_errors = true, null_padding = true, strict_mode = false)")


EXCEL_MAX_ROWS = 1048576  # header included


def csv_files(sources):
    for s in sources:
        p = pathlib.Path(s)
        pats = [str(p / "*")] if p.is_dir() else [s]
        for f in sorted(f for pat in pats for f in glob.glob(pat)):
            if os.path.isfile(f) and (re.search(r"\.csv(\.gz)?$", f, re.I) or not re.search(r"\.\w+$", f)):
                yield f


def scan_csv(path):
    """Line endings, field counts and repeated headers from the raw bytes, which
    a tolerant CSV reader normalises or silently skips."""
    opener = gzip.open if path.endswith(".gz") else open
    st = dict(file=path, lines=0, crlf=0, lf=0, unterminated=0, switches=0, first_switch=None,
              bad_fields=0, first_bad=None, header_repeats=0, blank=0, bom=False, nul=False, fields=0)
    prev = header = None
    n = 0
    with opener(path, "rb") as fh:
        for n, line in enumerate(fh, 1):
            if n == 1:
                st["bom"] = line.startswith(b"\xef\xbb\xbf")
                # v4.2: without a BOM, so that a header repeated by concatenating files still matches
                header = line.rstrip(b"\r\n").removeprefix(b"\xef\xbb\xbf")
                st["fields"] = header.count(b",") + 1
                quoted = b'"' in header
            end = "crlf" if line.endswith(b"\r\n") else "lf" if line.endswith(b"\n") else "unterminated"
            st[end] += 1
            if prev and end != prev and end != "unterminated":
                st["switches"] += 1
                st["first_switch"] = st["first_switch"] or n
            prev = end
            body = line.rstrip(b"\r\n")
            if b"\0" in body:
                st["nul"] = True
            if n == 1:
                continue
            if not body:
                st["blank"] += 1
            elif body.removeprefix(b"\xef\xbb\xbf") == header:
                st["header_repeats"] += 1
            elif not quoted and b'"' not in body and body.count(b",") + 1 != st["fields"]:
                st["bad_fields"] += 1
                st["first_bad"] = st["first_bad"] or n
        st["lines"] = n if prev else 0
    return st


def csv_format(con, sources):
    """Table csvfmt: one row per CSV file from scan_csv; empty for Parquet."""
    rows = [scan_csv(f) for f in csv_files(sources)]
    con.execute("""create or replace table csvfmt (file varchar, lines bigint, crlf bigint,
        lf bigint, unterminated bigint, switches bigint, first_switch bigint, bad_fields bigint,
        first_bad bigint, header_repeats bigint, blank bigint, bom boolean, nul boolean, fields bigint)""")
    for r in rows:
        con.execute("insert into csvfmt values (" + ", ".join("?" * 14) + ")", list(r.values()))
    con.execute(f"create or replace macro excel_max_rows() as {EXCEL_MAX_ROWS}")


# Columns every Java CICFlowMeter line writes as integers, and columns it writes as
# doubles (Double.toString: E notation from 1e7 up, 2.9999E7; NetFlowMeter and
# spreadsheets write 29999000; only Python writes a whole number as 29999000.0).
JAVA_INTS = ["src_port", "dst_port", "proto", "duration_us", "fwd_pkts", "bwd_pkts",
             "syn", "fin", "rst", "fwd_init_win", "bwd_init_win"]
JAVA_DOUBLES = ["flow_bytes_s", "flow_pkts_s", "flow_iat_mean", "flow_iat_max", "flow_iat_min"]
INDEX_NAME = r"^(unnamed: ?\d+|index|column0+|)$"


def sql_str(s):
    return "null::varchar" if s is None else "'" + s.replace("'", "''") + "'"


def post_tools(con, sources, cols, mapped):
    """Tables for traces of re-saving tools, from the raw text (empty for Parquet):
    pidx, per file, the values of a first column that looks like a saved pandas
    index; numfmt, per mapped column, integers written as x.0, and doubles of 1e7 or
    more by notation: Java's E (2.9999E7), Python's (29999000.0, 1e+16), plain digits
    (29999000: NetFlowMeter, a spreadsheet), a spreadsheet's or printf's E+NN
    (1.45E+07; big_sci3 of them with three or fewer significant digits, i.e.
    rounded), other decimals (29999000.5: Python or .NET, can't say); smaller
    doubles look the same from every writer."""
    con.execute("create or replace table pidx (file varchar, n bigint, ints bigint, lo bigint, hi bigint, nd bigint)")
    con.execute("""create or replace table numfmt (col varchar, kind varchar, n bigint, dotzero bigint,
        big bigint, big_e bigint, big_py bigint, big_plain bigint, big_frac bigint, big_sci bigint, big_sci3 bigint)""")
    files = list(csv_files(sources))
    first = cols[0] if files and re.match(INDEX_NAME, cols[0].strip().lower()) else None
    con.execute(f"create or replace macro index_column() as {sql_str(first)}")
    if not files:
        return
    if first is not None:
        v = f'try_cast(trim("{first}"::varchar) as bigint)'
        for fn in files:
            con.execute(f"""insert into pidx select ?, count(*), count({v}), min({v}), max({v}), count(distinct {v})
                            from {reader(fn)}""", [fn])
    parts = []
    for kind, names in (("int", JAVA_INTS), ("double", JAVA_DOUBLES)):
        for norm in names:
            if norm in mapped:
                t = f'trim("{mapped[norm]}"::varchar)'
                big = f"abs(try_cast({t} as double)) >= 1e7 and isfinite(try_cast({t} as double))"
                parts.append(f"""select {sql_str(mapped[norm].strip())}, '{kind}', count({t}),
                    count(*) filter (where regexp_matches({t}, '^-?[0-9]+\\.0+$')),
                    count(*) filter (where {big}),
                    -- Java: 1.0E16, 2.9999E7 (capital E, no plus, no leading zero)
                    count(*) filter (where {big} and regexp_matches({t}, '^-?[0-9]\\.[0-9]+E[1-9][0-9]*$')),
                    -- Python: whole numbers with .0, and 1e+16 from 1e16 up
                    count(*) filter (where {big} and regexp_matches({t}, '^-?([0-9]+\\.0+|[0-9](\\.[0-9]+)?e\\+[0-9]+)$')),
                    count(*) filter (where {big} and regexp_matches({t}, '^-?[0-9]+$')),
                    count(*) filter (where {big} and regexp_matches({t}, '^-?[0-9]+\\.[0-9]*[1-9][0-9]*$')),
                    -- spreadsheet General format or printf: 1.45E+07
                    count(*) filter (where {big} and regexp_matches({t}, '^-?[0-9](\\.[0-9]+)?E\\+[0-9]{{2,}}$')),
                    count(*) filter (where {big} and regexp_matches({t}, '^-?[0-9](\\.[0-9]{{0,2}})?E\\+[0-9]{{2,}}$'))
                    from raw""")
    if parts:
        con.execute("insert into numfmt " + " union all ".join(parts))


# Flow::Meter (native Zeek plugin) joined to conn.log: its fm.* columns as
# zeek-flowmeter's, so the zeek-flowmeter mapping and checks apply. IAT, active and idle
# times are microseconds in zeek-flowmeter; Flow::Meter writes them in seconds by default
# and in microseconds with FlowMeter::profile=zeek-flowmeter, so {us} is the factor that
# flowmeter_time_scale() reads from the data (after v4.2: was always 1e6, which put the
# profile's times 1e6 too high). Rates are 0 when the duration is 0 and use |duration|
# otherwise, as zeek-flowmeter's. The flow's smallest payload is over the directions that
# have packets (after v4.2: least() of both took an empty direction's 0).
FLOWMETER_AS_ZFM = {
    "fwd_pkts_tot": '"fm.orig_pkts"',
    "bwd_pkts_tot": '"fm.resp_pkts"',
    "flow_duration": 'coalesce("fm.duration", 0)',
    "flow_SYN_flag_count": '"fm.orig_syn" + "fm.resp_syn"',
    "flow_FIN_flag_count": '"fm.orig_fin" + "fm.resp_fin"',
    "flow_RST_flag_count": '"fm.orig_rst" + "fm.resp_rst"',
    "flow_ACK_flag_count": '"fm.orig_ack" + "fm.resp_ack"',
    "flow_CWR_flag_count": '"fm.orig_cwr" + "fm.resp_cwr"',
    "flow_ECE_flag_count": '"fm.orig_ece" + "fm.resp_ece"',
    "fwd_init_window_size": '"fm.orig_init_win"',
    "bwd_init_window_size": '"fm.resp_init_win"',
    "flow_pkts_payload.max": 'greatest("fm.orig_pay_max", "fm.resp_pay_max")',
    "flow_pkts_payload.min": ('case when coalesce("fm.orig_pkts", 0) > 0 and coalesce("fm.resp_pkts", 0) > 0 '
                              'then least("fm.orig_pay_min", "fm.resp_pay_min") '
                              'when coalesce("fm.orig_pkts", 0) > 0 then "fm.orig_pay_min" else "fm.resp_pay_min" end'),
    "fwd_header_size_tot": '"fm.orig_header"',
    "bwd_header_size_tot": '"fm.resp_header"',  # v4.2: E13 reads both directions
    "flow_iat.avg": '"fm.iat_mean" * {us}',
    "flow_iat.max": '"fm.iat_max" * {us}',
    "flow_iat.min": '"fm.iat_min" * {us}',
    "idle.min": '"fm.idle_min" * {us}',
    "active.max": '"fm.active_max" * {us}',
    "flow_pkts_per_sec": 'case when coalesce("fm.duration", 0) <> 0 then ("fm.orig_pkts" + "fm.resp_pkts") / abs("fm.duration") else 0 end',
    "payload_bytes_per_second": 'case when coalesce("fm.duration", 0) <> 0 then ("fm.orig_payload" + "fm.resp_payload") / abs("fm.duration") else 0 end',
}


def flowmeter_time_scale(con):
    """1e6 when Flow::Meter wrote IAT in seconds (default profile), 1 in microseconds (the
    zeek-flowmeter profile): on two-packet flows the one gap is the duration, in seconds."""
    r = con.execute("""select median("fm.iat_max" / "fm.duration") from raw_fm
        where "fm.orig_pkts" + "fm.resp_pkts" = 2 and "fm.duration" > 0.001 and "fm.iat_max" > 0""").fetchone()[0]
    return "1e0" if r is not None and 1e5 < r < 1e7 else "1e6"


def flowmeter(cols):
    """Flow::Meter output: flowmeter.log joined to conn.log by zfm_join.py."""
    return {"fm.orig_pkts", "fm.iat_total", "fm.active_n"} <= set(cols)


def build_view(con, sources):
    con.execute("create or replace view raw as " +
                " union all by name ".join(f"select * from {reader(s)}" for s in sources))
    cols = [r[0] for r in con.execute("describe raw").fetchall()]
    # rawt: the same rows with sniffed column types, for the generic checks.
    con.execute("create or replace view rawt as " +
                " union all by name ".join(f"select * from {typed_reader(s)}" for s in sources))
    if flowmeter(cols):
        have = set(cols)
        # v4.2: typed, so that the arithmetic in FLOWMETER_AS_ZFM also works on a CSV (all text
        # through reader()); and no trailing comma when every derived column is already there.
        con.execute("create or replace view raw_fm as " +
                    " union all by name ".join(f"select * from {typed_reader(s)}" for s in sources))
        us = flowmeter_time_scale(con) if {"fm.iat_max", "fm.duration"} <= have else "1e6"
        extra = ", ".join(f'{e.replace("{us}", us)} as "{n}"' for n, e in FLOWMETER_AS_ZFM.items()
                          if n not in have and all(f'"{c}"' not in e or c in have
                                                   for c in re.findall(r'"([^"]+)"', e)))
        con.execute("create or replace view raw as select *" + (f", {extra}" if extra else "") + " from raw_fm")
        con.execute("create or replace view rawt as select * from raw")
        cols = [r[0] for r in con.execute("describe raw").fetchall()]
    by_squash = {squash(c): c for c in cols}
    mapped = {}
    for norm, cands in COLUMNS.items():
        for c in cands:
            if squash(c) in by_squash:
                mapped[norm] = by_squash[squash(c)]
                break

    def col(norm, cast="double"):
        if norm not in mapped:
            return f"null::{cast} as {norm}"
        return f'try_cast(trim("{mapped[norm]}"::varchar) as {cast}) as {norm}'

    def text(norm):
        if norm not in mapped:
            return f"null::varchar as {norm}"
        return f'trim("{mapped[norm]}"::varchar) as {norm}'

    # Timestamps: epoch numbers in s/ms/us, or CICFlowMeter's date strings
    # (dd/MM/yyyy hh:mm:ss a, d/M/yyyy H:mm as in CIC-IDS2017's CSVs).
    ts = "null::double as ts"
    if "ts_raw" in mapped:
        t = f'trim("{mapped["ts_raw"]}"::varchar)'
        # Day-first (Java CICFlowMeter) unless the data proves month-first
        # (NetFlowMeter --absolute-time): a second field above 12 somewhere, none in the first.
        first, second = con.execute(f"""select
            count(*) filter (where try_cast(regexp_extract({t}, '^(\\d{{1,2}})/', 1) as int) > 12),
            count(*) filter (where try_cast(regexp_extract({t}, '^\\d{{1,2}}/(\\d{{1,2}})/', 1) as int) > 12)
            from raw""").fetchone()
        # month first only when the first field never exceeds 12 and the second does
        dm = "%m/%d/%Y" if second > 0 and first == 0 else "%d/%m/%Y"
        ts = f"""case
          when try_cast({t} as double) > 1e14 then try_cast({t} as double) / 1e6
          when try_cast({t} as double) > 1e11 then try_cast({t} as double) / 1e3
          when try_cast({t} as double) is not null then try_cast({t} as double)
          else epoch(coalesce(
            try_strptime({t}, '{dm} %I:%M:%S %p'),
            try_strptime({t}, '{dm} %H:%M:%S'),
            try_strptime({t}, '{dm} %H:%M'),
            try_strptime({t}, '%Y-%m-%d %H:%M:%S'),
            try_strptime({t}, '%Y-%m-%d %H:%M:%S.%g'),
            try_strptime({t}, '%Y-%m-%d %H:%M:%S.%f')))
        end as ts"""

    # Protocol as a number, or as a name (NTLFlowLyzer writes "TCP").
    proto = col('proto', 'bigint')
    if "proto" in mapped:
        p = f'upper(trim("{mapped["proto"]}"::varchar))'
        proto = (f"coalesce(try_cast({p} as bigint), case {p} when 'TCP' then 6 when 'UDP' then 17 "
                 f"when 'ICMP' then 1 when 'ICMPV6' then 58 end) as proto")
    # Duration in microseconds, or in seconds (NTLFlowLyzer's "duration",
    # zeek-flowmeter's "flow_duration", which squashes to CICFlowMeter's name).
    if zfm(cols):
        mapped["duration_s"] = mapped.pop("duration_us")
    dur = col('duration_us')
    if "duration_us" not in mapped and "duration_s" in mapped:
        dur = f'try_cast(trim("{mapped["duration_s"]}"::varchar) as double) * 1e6 as duration_us'

    con.execute(f"""create or replace view f as select
        {text('flow_id')}, {text('src_ip')}, {text('dst_ip')},
        {col('src_port', 'bigint')}, {col('dst_port', 'bigint')}, {proto},
        {text('ts_raw')}, {ts}, {dur},
        {col('fwd_pkts')}, {col('bwd_pkts')}, {col('syn')}, {col('fin')}, {col('rst')},
        {col('psh')}, {col('cwr')}, {col('fwd_psh')}, {col('fwd_urg')},
        {col('fwd_init_win')}, {col('bwd_init_win')}, {col('pkt_len_max')}, {col('pkt_len_min')}, {col('fwd_hdr_len')}, {col('bwd_hdr_len')},
        {col('flow_iat_mean')}, {col('flow_iat_max')}, {col('flow_iat_min')}, {col('pkt_iat_max')}, {text('source_file')},
        {col('flow_bytes_s')}, {col('flow_pkts_s')}, {col('idle_min')}, {col('active_max')},
        ({text('src_ip')[:-len(' as src_ip')]} like '%:%') as v6
        from raw""")
    # The raw columns with each row's start time, for checks that look for time
    # inside the features (E12 time_in_features).
    con.execute(f"create or replace view rawts as select *, {ts[:ts.rindex(' as ts')]} as __ts from raw")
    return cols, mapped


def zfm(cols):
    """zeek-flowmeter output (flowmeter.log, alone or joined to conn.log by zfm_join.py)."""
    return {"fwdpktstot", "flowduration", "flowiatavg"} <= {squash(c) for c in cols}


def lineage(cols):
    s = {squash(c) for c in cols}
    if flowmeter(cols):
        return "Flow::Meter (native Zeek plugin with zeek-flowmeter's features)"
    if zfm(cols):
        return "zeek-flowmeter (CICFlowMeter features computed in Zeek)"
    if {"uid", "history", "connstate"} <= s:
        return "Zeek conn log"
    if {"srcaddr", "ipprot", "fwdpktcnt"} <= s:
        return "LycoSTand (Rosay et al., LYCOS-IDS2017)"
    if "segmentpayloadlengthmax" in s or "fwdsegmentheaderlengthmin" in s:
        return "Huang et al. (fix/packet-segment-lengths)"
    if "mtimestampstart" in s:
        return "LSPR fork (Dijk et al.)"
    if "fwdtcpretranscount" in s or "totalconnectionflowtime" in s:
        return "Engelen et al. lineage"
    if any(c != c.lstrip() for c in cols) and "sourceip" in s:
        return "CICFlowMeter-V3 as released with CIC-IDS2017 (space-prefixed names)"
    if {"packetscount", "fwdpacketscount"} <= s:
        return "NTLFlowLyzer (Shafi et al., the CICFlowMeter authors' successor)"
    if "flowid" in s:
        return "CICFlowMeter (ahlashkari) or unknown fork"
    if "tot_fwd_pkts" in cols and "flow_iat_mean" in cols:
        return "Python cicflowmeter port (snake_case names)"
    if any(c.startswith("fwdiat") for c in s) and any(c.startswith("subflowfwd") for c in s):
        return "CICFlowMeter feature set (no Flow ID column)"
    return NOT_CIC


NOT_CIC = "not CICFlowMeter-like"

# v4 identifiers by type: F fingerprint, C capture, D flow definition, V coverage
# (traffic missing), E extractor error, H file handling, G generic. Old v1-v3 file
# numbers (C1-C27) map to these in the supplementary material and CHECK_IDS.md.
CHECK_IDS = {
    "timestamp_format": "F1", "time_and_length_units": "F2", "inferred_flow_timeout": "F3", "inferred_idle_timeout": "F6",
    "timestamp_resolution": "F4", "flow_id_order": "F5",
    "offload_frames": "C1", "disordered_input": "C2", "timestamps_out_of_range": "C3",
    "file_boundaries": "C4", "capture_loss": "C5",
    "timeout_splits": "D1", "split_syn_retries": "D2", "direction_guessed": "D3",
    "ipv6_present": "V1", "icmp_missing": "V2", "udp_present": "V3", "unsupported_traffic": "V4",
    "single_packet_flows_missing": "V5",
    "ipv6_zero_flags": "E1", "ipv6_protocol_0": "E2", "ipv4_frames_as_ipv6": "E3", "ipv6_milliseconds": "E4",
    "ipv6_udp_header_length": "E5", "tcp_flag_counts": "E6", "split_after_first_fin": "E7",
    "split_after_fin_exchange": "E8", "first_packet_twice": "E9", "infinite_rates": "E10",
    "iat_timestamp": "E11", "time_in_features": "E12", "impossible_header_length": "E13",
    "flag_columns_permuted": "E14",
    "post_processing": "H1", "csv_format": "H2", "spreadsheet_row_cap": "H3", "rows_dropped_by_reader": "H4",
    "post_processing_tools": "H5", "pandas_index": "H6", "number_rewritten": "H7",
    "address_family": "G1", "split_gap": "G2", "ecn_order": "G3",
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sources", nargs="+")
    ap.add_argument("--name", default=None)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    con = duckdb.connect()
    con.execute("set TimeZone = 'UTC'")
    # Spill to disk rather than be killed on multi-million-row CSVs.
    # FLOWLINT_MEMORY raises the limit for very large datasets (v2.0.2, rule 3:
    # the default is unchanged, and the limit changes no verdict that completes).
    con.execute(f"set memory_limit = '{os.environ.get('FLOWLINT_MEMORY', '4GB')}'")
    con.execute("set preserve_insertion_order = false")
    # DuckDB 2.0.0 fails to bind split_part(...) = constant on an all-NULL column
    # (duckdb#26813, fixed after 2.0.0); drop once on a release with the fix.
    con.execute("set disabled_optimizers = 'statistics_propagation'")
    cols, mapped = build_view(con, a.sources)
    csv_format(con, a.sources)
    con.execute(f"create or replace macro lineage_name() as {sql_str(lineage(cols))}")
    post_tools(con, a.sources, cols, mapped)
    name = a.name or a.sources[0]
    results = []
    # Zeek conn logs (as parquet or JSON) get their own checks over view z.
    # zeek-flowmeter joined to conn.log has these too, but carries the
    # CICFlowMeter feature set, so it gets the CICFlowMeter checks.
    zeek = {"uid", "history", "conn_state"} <= set(cols) and not zfm(cols)
    checkdir = HERE / ("checks_zeek" if zeek else "checks")
    if zeek:
        # v4.2: Zeek's JSON writer omits unset fields, so a small log can lack duration (no
        # connection with two packets) or missed_bytes: null, not a binder error.
        opt = lambda c, ty: f"{c}::{ty} {c}" if c in cols else f"null::{ty} {c}"
        con.execute(f"""create or replace view z as select ts::double ts, uid, proto,
            "id.orig_h" orig_h, "id.orig_p"::bigint orig_p, "id.resp_h" resp_h, "id.resp_p"::bigint resp_p,
            {opt('duration', 'double')}, history, conn_state, {opt('missed_bytes', 'bigint')} from raw""")
    # Checks that assume CICFlowMeter's column meanings are n/a on other extractors'
    # output; only those marked "-- scope: generic" (the CSV, the capture) run there.
    gated = not zeek and lineage(cols) == NOT_CIC
    for sql in sorted(checkdir.glob("*.sql")):
        text = sql.read_text()
        skip = gated and "-- scope: generic" not in text
        try:
            # Rows of a multi-row check by check name: UNION ALL order varies by run.
            for row in sorted(con.execute(text).fetchall(), key=lambda r: r[0]):
                if skip:
                    row = (row[0], "n/a", None, None, "lineage is not CICFlowMeter: this check assumes its column meanings")
                results.append(dict(zip(["check", "verdict", "affected", "total", "detail"], row)))
        except duckdb.Error as e:
            results.append({"check": sql.stem, "verdict": "n/a" if skip else "error", "affected": None,
                            "total": None, "detail": "lineage is not CICFlowMeter" if skip
                            else str(e).splitlines()[0][:200]})
    # Generic checks (v4): Python modules that find their columns by value and name,
    # independent of the lineage, so they run on every input (checks_generic/).
    for mod in sorted((HERE / "checks_generic").glob("g*.py")):
        spec = importlib.util.spec_from_file_location(mod.stem, mod)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        try:
            results.extend(m.run(con))
        except duckdb.Error as e:
            results.append({"check": m.CHECK, "verdict": "error", "affected": None, "total": None,
                            "detail": str(e).splitlines()[0][:200]})
    for r in results:
        r["id"] = CHECK_IDS.get(r["check"], "")
    results.sort(key=lambda r: ("FCDVEHG".find(r["id"][:1]) if r["id"] else 9,
                                int(r["id"][1:]) if r["id"][1:].isdigit() else 0, r["check"]))
    if a.json:
        json.dump({"dataset": name, "lineage": lineage(cols), "mapped": mapped, "results": results},
                  sys.stdout, indent=1, default=str)
        print()
        return
    print(f"dataset: {name}\nlineage: {lineage(cols)}\nmapped:  {len(mapped)}/{len(COLUMNS)} columns")
    for r in results:
        aff = "" if r["affected"] is None else f"{r['affected']}/{r['total']}"
        print(f"  {r['id']:<4} {r['verdict']:<6} {r['check']:<24} {aff:<20} {r['detail'] or ''}")


if __name__ == "__main__":
    main()
