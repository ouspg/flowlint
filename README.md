# flowlint

flowlint reads a network flow dataset as released, the CSV or Parquet feature table, and
reports what produced it and what happened to it on the way. It needs neither the packet
captures nor the extractor's source. From the table alone it tells:

- **which extractor family wrote it**: the CICFlowMeter lines (V3 as released with
  CIC-IDS2017, the ahlashkari V4 line, Engelen et al.'s and Huang et al.'s forks, the Python
  port, the LSPR fork), LycoSTand, NTLFlowLyzer, Zeek, zeek-flowmeter and Flow::Meter;
- **which capture and extractor faults affected it, and on how many rows**: connections split
  at the first FIN or after the FIN exchange, broken flag counters, IPv6 and ICMP dropped or
  misread, one-packet flows missing, capture time leaking into feature columns, merged
  (offloaded) packets, and more;
- **what was done to the file afterwards**: a spreadsheet re-save (lost seconds, a row cap,
  rounded numbers), pandas, files from different programs joined together.

Every check returns a verdict, the rows affected out of the rows it looked at, and a sentence
saying what happened to the traffic.

## Running it

    pip install duckdb==2.0.0
    python3 flowlint.py 'path/to/*.csv' --name MyDataset          # text report
    python3 flowlint.py 'path/to/*.csv' --name MyDataset --json   # the same as JSON

Give one or more files or quoted glob patterns. flowlint reads CSV (also gzipped), Parquet and
Zeek logs written as JSON (`*.log`, `*.log.gz`), and matches columns by name across the
CICFlowMeter, NTLFlowLyzer and Zeek naming schemes. For zeek-flowmeter or Flow::Meter output, first join `flowmeter.log` to
`conn.log` with `zfm_join.py CONN_LOG FLOWMETER_LOG OUT.parquet`.

To compare two extractions of the same traffic row by row (a release against a rerun of its
extractor on the pcaps, or against Zeek's `conn.log`):

    python3 flowdiff.py released.csv rerun.csv [--offset auto] [--features] [--dump rows.parquet]

`--features` also compares values on the matched rows: flowlint's normalised columns, and
every numeric column both files name alike (two versions of one extractor), with forward
and backward columns swapped where the two files saw a flow's first packet differently.
Per column it gives the share equal, the share within 1%, the median ratio where they
differ (a constant ratio is a unit), and the row with the largest difference.

DuckDB's memory limit is 4 GB, and it spills to disk beyond that. For tens of millions of rows,
set `FLOWLINT_MEMORY=24GB` (or more). One step scans every numeric column at once, so on the
largest inputs memory grows with DuckDB's thread count. flowlint has no option for that yet.
flowlint-repro's `reports/v4.0/rerun-2026-12-07/` shows the two-thread wrapper that ran
63 million rows within 48 GB.

**DuckDB versions.** The released checks were frozen and run on DuckDB 2.0.0. DuckDB 1.5.3 to
1.5.6 mis-parse some timestamps (duckdb#26217) and should not be used. DuckDB 2.0.0 fails to
bind one check's query (duckdb#26813), so flowlint disables one optimizer
(`statistics_propagation`) on every connection. DuckDB 2.0.1 fixes that bug and runs flowlint
as it is, with the workaround in place: v4.0 gave the same verdicts and counts on 2.0.1 as on
2.0.0 for every input in flowlint-repro that could be rerun (`reports/v4.0/duckdb-2.0.1/`).

## Reading the report

    dataset: cicids2017-orig
    lineage: CICFlowMeter (ahlashkari) or unknown fork
    mapped:  25/27 columns
      F1   fire   timestamp_format          d/M/yyyy H:mm, no seconds, no AM/PM, ...
      C1   fire   offload_frames   463336/2830743   packets longer than an Ethernet frame ...
      D1   fire   timeout_splits   14090/1829554    long connections cut at the 120 s ...

| Verdict | Meaning |
|---|---|
| `fire` | a fault or data loss is present |
| `info` | a property worth reporting, not a fault in itself |
| `clean` | the check ran and found nothing |
| `n/a` | the check cannot run on this input (a column is missing, or the lineage is not one the check knows) |

Checks are numbered by type: **F** fingerprint (which extractor and settings), **C** capture,
**D** flow definition, **V** coverage (traffic missing), **E** extractor error, **H** file
handling after extraction, **G** generic (independent of the extractor). One SQL file per check
is in `checks/` (`checks_zeek/` for Zeek logs), the generic checks are Python modules in
`checks_generic/`, and `CHECK_IDS.md` maps the identifiers. Checks that assume CICFlowMeter's
column meanings return `n/a` on other extractors' output.

### The checks

The F checks tell which extractor wrote the file and with what settings; the others find a
fault. The D checks report a design choice rather than a bug, but one that changes what a row
is. The Since column gives the first tagged release with the check; F2 was extended in v4. `CHECK_IDS.md`
gives the v1 to v3 identifiers.

| ID | Check | What it finds | Since |
|---|---|---|---|
| F1 | timestamp_format | how the Timestamp column is written, a lineage hint (12-hour clock without AM/PM, local time, epoch) | v1 |
| F2 | time_and_length_units | time kept in whole microseconds (Java CICFlowMeter, or any tool that keeps the capture's integer timestamps) or as floats (the Python ports); packet lengths as payload, IP or frame bytes | v1, v4 |
| F3 | inferred_flow_timeout | the flow timeout, from the longest durations | v1 |
| F4 | timestamp_resolution | the Timestamp column's resolution (whole minutes rule out the boundary checks) | v1 |
| F5 | flow_id_order | whether the Flow ID keeps a fixed endpoint order instead of the flow's direction | v1 |
| F6 | inferred_idle_timeout | the idle timeout, bounded by the longest gap inside a row and the shortest silence after which a connection was split | unreleased |
| C1 | offload_frames | packets longer than an Ethernet frame, segments merged by the capturing host | v1 |
| C2 | disordered_input | negative durations from packets out of time order | v1 |
| C3 | timestamps_out_of_range | flows dated far from the rest, from corrupt capture timestamps | v2 |
| C4 | file_boundaries | connections cut where one capture file ends and the next begins | v1 |
| C5 | capture_loss | Zeek only: TCP connections with sequence gaps | v1 |
| D1 | timeout_splits | long connections cut at the flow timeout and continued without a SYN | v1 |
| D2 | split_syn_retries | retried connection attempts written as flows of their own | v1 |
| D3 | direction_guessed | Zeek only: connections whose direction rests on Zeek's heuristics | v1 |
| V1 | ipv6_present | no IPv6 rows at all, possibly dropped by the extractor | v1 |
| V2 | icmp_missing | no ICMP rows, with ICMP and other traffic written as protocol 0 | v2 |
| V3 | udp_present | no UDP rows at all | v3-ntl |
| V4 | unsupported_traffic | traffic the extractor did not decode: tunnels, fragments and other protocols as protocol 0 | v1 |
| V5 | single_packet_flows_missing | no one-packet flows, because the extractor writes only flows of two or more packets | v1 |
| E1 | ipv6_zero_flags | IPv6 TCP rows with flag counts and windows all zero | v1 |
| E2 | ipv6_protocol_0 | IPv6 packets with extension headers written as protocol 0 | v1 |
| E3 | ipv4_frames_as_ipv6 | IPv4 frames decoded as IPv6, with MAC bytes as addresses | v1 |
| E4 | ipv6_milliseconds | IPv6 start times 1,000 times too small | v2 |
| E5 | ipv6_udp_header_length | IPv6 UDP header lengths taken from a stale TCP header | v2 |
| E6 | tcp_flag_counts | broken TCP flag counters (SYN count zero on most TCP rows) | v1 |
| E7 | split_after_first_fin | connections cut at the first FIN, the rest written as small flows without a SYN | v1 |
| E8 | split_after_fin_exchange | the final ACK written as a flow of its own | v3-ntl |
| E9 | first_packet_twice | a lone packet counted twice, as a two-packet flow with no gap (the Python port) | v1 |
| E10 | infinite_rates | rates divided by a zero duration (Infinity, NaN) | v1 |
| E11 | iat_timestamp | inter-arrival statistics that are the packet's capture time (NTLFlowLyzer) | v3-ntl |
| E12 | time_in_features | other columns holding the row's own capture time | v3-ntl |
| E13 | impossible_header_length | header lengths no packet can have (negative, over 150 bytes a packet), as jnetpcap returns when header objects race | v4.2 |
| E14 | flag_columns_permuted | flag counts under the wrong headers (CICFlowMeter to 2018 wrote them in HashMap order: the SYN column holds PSH) | unreleased |
| H1 | post_processing | exact duplicate rows, 5-tuples that never repeat (deduplicated or merged), a source-file column | v1 |
| H2 | csv_format | line endings, field counts and joined files, from the raw bytes | v2 |
| H3 | spreadsheet_row_cap | files of exactly 1,048,575 rows, cut by a spreadsheet | v2 |
| H4 | rows_dropped_by_reader | rows in the files that the CSV reader skipped | v2 |
| H5 | post_processing_tools | which tools the file went through (spreadsheet, pandas) | v3-l2 |
| H6 | pandas_index | a saved pandas index as the first column | v3-l2 |
| H7 | number_rewritten | large numbers rewritten in another tool's notation or rounded | v3-l2 |
| G1 | address_family | numeric columns that differ between IPv4 and IPv6 rows of the same protocol | v4 |
| G2 | split_gap | rows that start right where the previous row on their 5-tuple ended | v4 |
| G3 | ecn_order | CWR and ECE counts in handshake-only connections that cannot both be right | v4 |

The check files' header comments say more: which extractor versions have the fault, and how the
check tells it from real traffic.

A fired check says the fault is in the file. Whether it matters for a given use is a second
question. `l2flags.py` flags each row the way the aggregate checks count it and compares the
flags with the dataset's labels, so a user can see whether the faulty rows follow the attack
classes. Without labels, `--rt-list FILE` takes the label from an address list instead, such as an
exercise's red-team hosts: a plain list of addresses and CIDRs, or YAML with `--rt-key` naming
the list. A row is "red team" if either endpoint is in the list, and neither the list nor any
address is printed. That tests whether the extractor's artifacts mark one party's traffic.
`bmatch.py` scores a row flag against Zeek's connections for the same captures.
`explore/` holds prototypes and one-off analyses, which its README describes.

## Versions and registrations

The checks were frozen as tagged releases before each held-out dataset was opened, and the
predictions for each were registered on OSF first. `PROTOCOL.md` has the rules and the
changes and predictions up to v2; the later registrations below list their own.

| Tag | Registration | Evaluated on |
|---|---|---|
| `v1` | [osf.io/hq56k](https://osf.io/hq56k) | CSE-CIC-IDS2018 |
| `v2` | [osf.io/3xmbp](https://osf.io/3xmbp) | CIC-DDoS2019, InSDN, CIPMAIDS2023-1, CRCDDoS2022, CIC-IoT2023 |
| `v3-l2` | [osf.io/qtynj](https://osf.io/qtynj) | Level 2: row flags against labels and hosts |
| `v3-ntl` | [osf.io/r94pw](https://osf.io/r94pw) | BCCC-CIC-IDS2017 (NTLFlowLyzer) |
| `v4.0` | [osf.io/tbrxe](https://osf.io/tbrxe) | CIC-IDS2017 captures re-extracted, BCCC-CSE-CIC-IDS2018, HIKARI-2021 |

### Since the paper

The paper reports tag `v4.0`. The two versions after it were not registered. Tag `v4.1` added
the fixes found by osf.io/tbrxe, and its verdict changes against v4.0 are listed in
flowlint-repro (`reports/v4.1/verdict-diff-vs-v4.0.txt`). Tag `v4.2`, the current `master`,
adds fixes from code reviews, one check and three explore scripts. What v4.2 changes, and
whether it moves a number in the paper:

- Checks give n/a instead of clean, or an error, when the columns they need are missing or
  empty, and they leave out NaN and out-of-range values. Run over the paper's datasets, v4.2
  changes no verdict in the paper's tables. Apart from the new E13, G2 changes verdict on two
  datasets (next item), and C4 goes from n/a to clean on six of the synthetic canaries in the
  supplement's verdict figure: they have the columns C4 needs but no rows it could count.
  Twelve more canaries of that figure could not be rerun (flowlint-repro, `reports/v4.2/`).
  Elsewhere, counts move by a few rows where row-hash tie-breaks reorder exact
  ties (D2, E7, G2). Liu et al.'s CSE-CIC-IDS2018 (63 million rows) was compared with the
  two-thread wrapper (see above): every line is the same except E13, which fires on 23,693
  rows with a negative header length.
- G2 breaks ties by a row hash. In v4.1 two runs could differ by a few hundred rows
  (425,260 and 425,112 on CIC-IDS2017 as released). G2 now gives n/a when start times are
  whole minutes, since gaps between rows cannot be measured there. On CIC-IDS2017 as released
  and on InSDN it goes from fire to n/a. The paper reports no G2 result for either.
- E13 impossible_header_length is new: header lengths no packet can have. It fires on 13.1
  million rows of CIC-DDoS2019. In 2.9 million of them the forward header length holds the
  flow's destination address, which is the victim and so gives away the label. It was found
  after the paper and is exploratory. The predictions were committed before the run over the
  paper's datasets (`explore/hdr_bound.py`, results in `explore/hdr_bound.md`).
- `explore/fmn_vs_zfm.py` matches the two Zeek runs on uid, or else on the 5-tuple, start time
  and history, leaving out rows that share a key. The registered H4b comparison matched on
  5-tuple and start time alone, which paired a few connections crosswise on Thursday and
  Friday of CIC-IDS2017. The paper's "all but 102 of the 2,110,405 connections" becomes 92 of
  2,110,387, all of them ICMP (flowlint-repro, `reports/tbrxe/A4/h4b2-reg.out`, next to the
  registered output).
- `bmatch.py` breaks score ties by label, and `l2flags.py` compares the hour-edge rows with
  all rows in scope. Recomputed with v4.2, the paper's split-flag scores on CIC-IDS2017 come
  out identical, from the released flags and from flags recomputed by v4.2. The hour-edge
  shares of flagged rows are unchanged. The share of all rows they are compared with moves by
  at most 0.2 points (5.8% to 6.0% on CIC-IDS2017).

After v4.2 (unreleased):

- E14 flag_columns_permuted is new: a separate test for flag counts under the wrong headers.
  The fault is known: Rosay et al. (ICISSP 2022) found the SYN and PSH counts, and the FIN and
  URG counts, inverted in CIC-IDS2017, and Engelen et al.'s regeneration does not have it. E6
  already flagged part of it, since the column headed "SYN Flag Count" holds the PSH count and
  is zero on most TCP rows; E6 is unchanged as registered. CICFlowMeter up to 2018 (commit
  50d668d) wrote the eight counts in Java `HashMap` order, and counted flags on the first
  packet only, so "Fwd PSH Flags" equals the column headed "SYN Flag Count" on every row. E14
  fires on that: on all TCP rows of CIC-IDS2017 and CSE-CIC-IDS2018 as released, clean on
  Engelen et al.'s regeneration. The full mapping is in the check's header comment. The
  equality was also reported, after the paper was submitted, in
  [ahlashkari/CICFlowMeter#178](https://github.com/ahlashkari/CICFlowMeter/issues/178)
  (2026-12-17). Exploratory and unregistered. Four column aliases are added for it, so the
  "mapped" line counts four more columns.
- F6 inferred_idle_timeout is new, info only. An extractor that ends a flow after T seconds
  of silence leaves no row with a packet gap above T, and splits a connection that falls
  silent for longer and resumes. So the largest IAT max of any row bounds T from below, and
  the smallest gap at which an unclosed connection was split, not at the flow timeout,
  bounds it from above. Splits after a shorter silence than a gap kept inside another row
  mean the rows were not all made with one setting. BCCC-cPacket-IDS-2026 gives
  [59.988, 60.117] s on a Pretraining file and at least 60.288 s on a Training file, two
  settings in one release (`explore/cpacket2026_results.md`). F6 reads NTLFlowLyzer's
  `packet_IAT_max` through an alias of its own, so the registered checks see the columns
  they saw.
- `flowdiff.py A B` compares two flow files of the same traffic row by row: a released
  dataset against a re-extraction from its pcaps, or an extractor against Zeek. It reads
  anything flowlint reads, finds the clock offset between the two (a CSV written in local
  time), pairs rows on their endpoints and start time, and puts every row in a class:
  matched with the same packets, matched with more packets on one side (by direction),
  inside a row of the other file (a piece of a flow the other kept whole), or without a
  counterpart. On BCCC-cPacket-IDS-2026 it explains every released row of three files
  against reruns of NTLFlowLyzer and against Zeek. With `--features` it compares the values
  of matched rows too, column by column.

- Flow::Meter mapping fixed: with `FlowMeter::profile=zeek-flowmeter`, Flow::Meter writes IAT,
  active and idle times in microseconds, and the mapping multiplied them by 1e6 again, as for
  the default profile's seconds. The factor is now read from the data (two-packet flows, whose
  one gap is their duration). The flow's smallest payload no longer takes the 0 of a direction
  without packets. Found with `flowdiff.py --features` on Flow::Meter's MAWI differential run.
  No verdict changes on Flow::Meter's MAWI run, either profile. F2's packet-length note does:
  "minimum 0 on 100% of TCP rows" becomes 98% (IPv4) and 95% (IPv6), with the same
  conclusion (payload bytes); the released default-profile reports would read the same way.
  On profile output E11 goes from 1 affected row to 0 (clean either way).

The reports, inputs and scripts behind the paper are in
[ouspg/flowlint-repro](https://github.com/ouspg/flowlint-repro).

## Citing

If you use flowlint, please cite the paper:

> Pekka Pietikäinen. flowlint: Auditing network intrusion detection datasets from the feature
> table alone. arXiv:2612.12931, 2026. <https://arxiv.org/abs/2612.12931>

`CITATION.cff` has the same in machine-readable form; GitHub's "Cite this repository" uses it.
The paper is under review. The version it reports, v4.0, is archived on Zenodo as
[10.5281/zenodo.24966106](https://doi.org/10.5281/zenodo.24966106), and the reports and scripts
behind the paper as [10.5281/zenodo.24966251](https://doi.org/10.5281/zenodo.24966251).

## License

Apache License 2.0 (`LICENSE`).
