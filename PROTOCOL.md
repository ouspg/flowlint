# flowlint v1: frozen checks and dataset protocol

flowlint reports what a flow extractor (CICFlowMeter and its forks and
reimplementations) did to a published flow dataset, from the CSV or Parquet
alone. This file records which checks were fixed before which datasets were
run, so that results on the held-out datasets can be read as confirmatory.

Frozen: version v1 (git tag `v1`), then v2 (git tag `v2`, 2026-11-03; see the
end of this file). Checks are the SQL files in `checks/`
(CICFlowMeter-style CSVs) and `checks_zeek/` (Zeek conn logs), run by
`flowlint.py`; the column map and timestamp parsing in `flowlint.py` are part of
the frozen version.

## Checks (v1)

| Check | Finds |
|---|---|
| ipv6_present | no IPv6 rows at all (stock CICFlowMeter reads IPv4 only unless enabled; Python ports filter IPv4) |
| ipv6_zero_flags | IPv6 TCP rows with all flags and windows zero while IPv4 rows have them (IPv6 TCP header never read) |
| ipv6_protocol_0 | IPv6 rows with protocol 0 |
| infinite_rates | NaN/infinite rates; negative rates on rows with a nonzero duration; a negative placeholder on zero-duration rows is info |
| offload_frames | packets longer than an Ethernet frame (capture-host segment merging) |
| inferred_flow_timeout, timestamp_resolution | settings read from the output (info) |
| file_boundaries | reversed SYN-less bursts on a grid: per-file extraction of a rotated capture (single bursts are info) |
| timeout_splits | long connections cut at the flow timeout and continued without a SYN |
| flow_id_order | Flow ID endpoint convention (lineage hint, info) |
| disordered_input | negative durations of 1 ms or more: input not in time order (microsecond jitter is info) |
| ipv4_frames_as_ipv6 | IPv4 frames decoded as IPv6 (MAC and IPv4 header bytes as addresses) |
| unsupported_traffic | traffic the extractor did not decode, by class (tunnel, fragment, routing, MLD, garbage incl. ARP read as IPv4), counted in packets |
| split_after_first_fin | connections cut at the first FIN, closing packets as separate flows |
| split_syn_retries | retried connection attempts split off as their own flows |
| tcp_flag_counts | SYN counter zero on most TCP rows |
| single_packet_flows_missing | (almost) no one-packet flows: written only from two packets on |
| first_packet_twice | a lone packet counted twice (two-packet flows at the same instant) |
| time_and_length_units | lineage fingerprint: whole-microsecond vs float-epoch time; payload, IP or frame lengths (info) |
| post_processing | duplicate rows, empty rows, every 5-tuple exactly once, merged source files |
| timestamp_format | timestamp format as lineage hint; fires on a 12-hour clock without AM/PM, zone-less local time, or time since capture start |
| z01_file_boundaries, z02_capture_loss, z03_flipped | Zeek conn logs: file starts, missed bytes, direction guesses |

Verdicts: fire (a fault or data loss), info (a property to report), clean, n/a
(the columns or data needed are missing).

## Datasets

**Development** (checks were written and tuned on these; results exploratory):
CIC-IDS2017 as released (UNB GeneratedLabelledFlows), Engelen et al.'s
corrected CIC-IDS2017 (WTMC 2021), LYCOS-IDS2017 (LycoSTand output), LSPR23,
LSPR24, TRUSTLab (Villafranca, Tasic & Cano, 2026), a synthetic edge-case pcap
(`synth.py`) run through several extractors, and an internal capture that is not
released (including controls: stock CICFlowMeter with IPv6 enabled, the Python
cicflowmeter port 0.5.0, CICFlowMeter V3.0, NetFlowMeter, input out of time
order, per-file extraction of a rotated capture).

**Held-out, run with v1** (not opened before this freeze; run once; all
verdicts reported): CSE-CIC-IDS2018 (processed CSVs, AWS bucket
`cse-cic-ids2018`).

**Reserve, run with v2** (not opened before the v2 freeze): CIC-DDoS2019,
CIC-IoT2023, InSDN, CRCDDoS2022 (CRC-Center/CRCDDoS2022), CIPMAIDS2023-1
(muhamad-ali/ML-NIDS); negative controls with other extractors: NF-* NetFlow
datasets, UNSW-NB15, TON_IoT.

## Rules

1. Each held-out dataset is run once per frozen version; every verdict is
   reported, including n/a.
2. A check added or changed after this freeze belongs to v2, recorded with its
   date and the datasets already seen. It is exploratory on those datasets and
   confirmatory only on reserve datasets not yet run.
3. Fixes that change no verdict on any development dataset (crashes, parsing of
   a new column name) may be made between versions and are listed here.

## Fixes under rule 3

**v1.0.1** (2026-11-02). v1 did not pin a DuckDB version; the registered run
used 1.5.3.

- CSV reading with `strict_mode = false`. CSE-CIC-IDS2018's
  Thuesday-20-02-2018 file mixes line endings (CRLF on its first 577,787 lines,
  LF after), which the strict parser rejects; v1 reported the file missing.
- DuckDB pinned to 2.0.0. In 1.5.3 to 1.5.6, `try_strptime` reads past the end
  of an input shorter than its format (duckdb#26217), as with CIC-IDS2017's
  seconds-less timestamps; v1 crashed intermittently on that dataset.
- `set disabled_optimizers = 'statistics_propagation'`. DuckDB 2.0.0 fails to
  bind `split_part(...) = constant` on a column that is NULL in every row
  (duckdb#26813, fixed after 2.0.0), which broke two checks on datasets without
  IP columns. To be dropped on a DuckDB release with the fix.

Verdicts were compared against v1 on DuckDB 1.5.3 on CIC-IDS2017 as released,
Engelen et al.'s CIC-IDS2017, TRUSTLab, LYCOS-IDS2017 Monday and the seven
controls, and on LSPR23 and LSPR24 (added 2026-11-02; the synthetic pcap's
outputs were not rerun), and
against the registered v1 result on the nine CSE-CIC-IDS2018 files v1 read: no
verdict changed. Counts in split_after_first_fin, split_syn_retries and
timeout_splits vary by a few rows between runs of either version (ties on
second-resolution timestamps), as does the order of multi-row output.

**v2.0.1** (2026-11-04, tag `v2.0.1`). post_processing on datasets without any
address, timestamp or packet-count column (CIC-IoT2023's own feature set): v2
counted every row there as empty, which made the duplicate count negative; an
empty row is now one whose every field is blank. Verdicts compared with v2 on
the 24 development and control inputs: all identical.

**v2.0.2** (2026-11-04, tag `v2.0.2`). The environment variable FLOWLINT_MEMORY
overrides DuckDB's 4 GB memory limit; the default is unchanged, so every run
without it is identical to v2.0.1. post_processing's ungrouped
`count(distinct ...)` cannot spill to disk and ran out of memory on Liu et al.'s
CSE-CIC-IDS2018 release (63M rows, run after the registrations, exploratory).

## v2 (frozen 2026-11-03, tag `v2`; rule 2)

Checks added or changed after v1, with the date and the datasets already seen
when they were written. They are exploratory on those datasets and
confirmatory only on reserve datasets run after the v2 freeze.

| Date | Check | Change | Datasets already seen |
|---|---|---|---|
| 2026-11-02 | csv_format, spreadsheet_row_cap, rows_dropped_by_reader (19_csv_format) | new: raw-byte scan of each CSV for line endings that switch inside a file, field counts that differ from the header, repeated header lines, NUL bytes; files of exactly 1,048,575 data rows; rows the CSV reader skipped | all development datasets, CSE-CIC-IDS2018 |
| 2026-11-02 | timestamps_out_of_range (20) | new: flows more than 400 days from the median start (corrupt capture timestamps; CSE-CIC-IDS2018: 14 protocol-0 flows dated January 1970) | all development datasets, CSE-CIC-IDS2018 |
| 2026-11-02 | disordered_input (10) | leaves out the flows timestamps_out_of_range reports (they made it fire on two CSE-CIC-IDS2018 files) | same |
| 2026-11-02 | icmp_missing (21) | new: protocol-0 rows and no protocol-1 row | same |
| 2026-11-02 | tcp_flag_counts (14) | counts all TCP rows when the address family is unknown (no address columns) instead of n/a | same |
| 2026-11-02 | timeout_splits (08), split_after_first_fin and split_syn_retries (13), file_boundaries (07) | ties on same-second timestamps broken deterministically (largest flow first, then a row hash); counts no longer vary between runs | same |
| 2026-11-02 | all multi-row checks (flowlint.py) | rows sorted by check name | same |
| 2026-11-02 | ipv6_milliseconds (22) | new: IPv6 durations ~1000x shorter than IPv4, or raw start times three digits shorter (stock IPv6 path in milliseconds) | all development datasets, CSE-CIC-IDS2018; controls: stock with IPv6 on (fires), fixed branch (clean) |
| 2026-11-02 | ipv6_udp_header_length (23) | new: IPv6 UDP header bytes per packet differ from IPv4 UDP (stock IPv6 path reads the TCP header's length); adds the Fwd Header Length column to the map | same |
| 2026-11-02 | all checks (flowlint.py, scope header) | lineage gate: on output whose lineage is "not CICFlowMeter-like" only checks marked `-- scope: generic` run (ipv6_present, file_boundaries, post_processing, the CSV checks, timestamps_out_of_range); the rest report n/a. Lineage now also recognises CICFlowMeter's feature names without Flow ID (CSE-CIC-IDS2018's processed files, TRUSTLab) and the Python port's snake_case names | all development datasets, CSE-CIC-IDS2018, LSPR23/24; control: nfstream output (gated) |
| 2026-11-02 | timestamp parsing (flowlint.py) | ISO timestamps with fractional seconds (`2026-04-21 14:06:50.010`, unpatched Huang/Engelen Cmd output) parsed; they came out NULL before, so time-based checks skipped those rows | found on the synthetic pcap (synth.py) |
| 2026-11-02 | timeout_splits (08) | 5-tuple without direction (a continuation can start with a server packet); SYN test dropped when the SYN counter is broken (V3 counts 1 on SYN-less continuations); n/a when durations are not microseconds or there are no address columns (v1 grouped by the destination port alone on CSE-CIC-IDS2018's processed files and fired spuriously on five of them) | all development datasets, CSE-CIC-IDS2018, LSPR23/24; synthetic canaries (synth.py via inject.py, 500 per case) |
| 2026-11-02 | ipv6_milliseconds (22) | start-time criteria only (raw magnitude, or parsed IPv6 start ~1000x earlier); the duration ratio depended on the traffic mix and fired on synthetic data without the bug | same |
| 2026-11-02 | timestamp parsing (flowlint.py); timestamp_format (18) message | ISO timestamps with microseconds parsed; zone-less local time attributed to the Python port or the unpatched Engelen/Huang command-line tool | same |
| 2026-11-02 | first_packet_twice (15) | 10,000-row minimum dropped (it belongs to single_packet_flows_missing); the check's own guard of 100 two-packet one-way flows stays. The Python port's synthetic output (7,730 rows) was n/a before | development datasets (all over 10,000 rows: no change); synthetic canaries |

Also seen while writing v2 (development, exploratory): the synthetic canaries
(synth.py's 44 cases, injected by inject.py: 500 per case alone, and 100 per case
alone and inside the first 100 MB of the MAWI samplepoint-F trace of 2026-10-31
05:00Z) run through eleven extractors: CICFlowMeter V3, stock with IPv6 enabled,
stock with the IPv6 fixes, Huang et al.'s line unpatched, patched and with the IPv6
fixes only, the Python port 0.5.0, NetFlowMeter, nfstream 6.6, Zeek 9 and Argus.
Per-case results inside real traffic were identical to the canaries alone for all
but the Python port, whose flow cuts follow the wall clock.

## v2 freeze: reserve datasets and predictions (2026-11-03)

Seen of the reserve datasets before this freeze: download logs, file names and
sizes (CIC listing), the READMEs (CRCDDoS2022, CIPMAIDS2023-1, CIC-IoT2023), and
an archive listing of InSDN's Kaggle copy (three CSV names, sizes and CRCs). No
CSV or archive content.

Each reserve dataset is run once with v2 (DuckDB 2.0.0) and every verdict is
reported. The predictions below are the confirmatory part: each listed check
verdict is a hit or a miss. The profiles come from the controls run on real
traffic (MAWI with canaries, see above), keeping only checks that depend on the
extractor and not on the traffic:

- **V3/V4 profile** (stock CICFlowMeter V3 and the CICFlowMeter-4 jar; both
  controls agree): lineage CICFlowMeter (ahlashkari) or unknown fork;
  ipv6_present fire; icmp_missing fire; tcp_flag_counts fire;
  single_packet_flows_missing fire; first_packet_twice clean;
  time_and_length_units info "whole microseconds" and "payload bytes".
- **V3 only:** timestamp_format fire (12-hour clock without AM/PM), as on
  CIC-IDS2017 as released.

| Dataset | Extractor as published | Predicted |
|---|---|---|
| CIC-DDoS2019 | CICFlowMeter V3 (CIC) | V3/V4 profile + V3 only |
| CIPMAIDS2023-1 | "Cicflowmeter-4" (README) | V3/V4 profile |
| InSDN (original CSVs) | CICFlowMeter, version not stated | V3/V4 profile |
| CRCDDoS2022 | not stated | lineage reported; if CICFlowMeter (ahlashkari) or unknown fork, the V3/V4 profile; otherwise no prediction |
| CIC-IoT2023 | the authors' own scripts | lineage not CICFlowMeter-like; every check without `-- scope: generic` n/a |

All other verdicts on these datasets are reported as exploratory findings. Negative
controls (NF-*, UNSW-NB15, TON_IoT) are optional; if run, the prediction is the
CIC-IoT2023 one.
