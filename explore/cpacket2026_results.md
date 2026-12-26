# BCCC-cPacket-IDS-2026: results (post-v4.2, unregistered)

Predictions: `cpacket2026_predictions.md` (3836533), committed before any CSV was opened.

Input: `CSVs/Pretraining/CSV-pretraining_part001.zip` (sha256
3919e1b156e74c1fcaea7f581ed237d74975a78243510edddff5e73c0a4c35df), the first of 38 zips. Of its 965
hourly CSVs, the 97 whose file number ends in 0 were run (689,400 rows); all 965 ran out of memory
at 40 GB (6.6 M rows, 347 columns, all read as text). One file alone (`pcap100`, 83,202 rows) gives
the same verdicts. flowlint at 88ca285 (E14 branch, v4.2 checks unchanged), DuckDB 2.0.0. The
full report is `cpacket2026_report.txt`. No dataset rows are included (BCCC terms).

| Check | Prediction | Result (97 files) | |
|---|---|---|---|
| lineage | NTLFlowLyzer | NTLFlowLyzer | hit |
| E11 iat_timestamp | fire, 50-80% | fire, 29.5% (one-packet flows) | fires; share below the range |
| E12 time_in_features | fire | fire, 18 IAT columns, up to 45.1% of rows | hit |
| E8 split_after_fin_exchange | fire | clean, 0.6% | miss |
| V1 ipv6_present | fire | fire, no IPv6 | hit |
| V2 icmp_missing | fire | clean: no ICMP, and no protocol-0 rows | miss |
| V3 udp_present | fire | fire, no UDP | hit |
| E14 flag_columns_permuted | n/a | n/a | hit |
| C2 disordered_input | fire if negative durations | none, clean | consistent |

E11 against Hasan's 67.8% (arXiv:2612.39747): E11 counts flows of one packet; Hasan counts flows
where either direction has one packet, closer to E12's per-direction IAT columns (45.1%). Theirs is
over a 5% sample of the whole release, this is part of one Pretraining zip.

Not predicted: D2 32.4% of TCP rows are retried connection attempts split off as flows; E7 16.2%
look like connections cut at the first FIN (mostly the capture's ICMP copies, see the
reproduction below); G2 14.9% of TCP rows start within 0.1 s of the previous row's end
on their 5-tuple; F3 flow timeout 300 s; F1 local time without a zone; H5/H7 the files went
through pandas. Answer to the question asked: a December 2026 release still carries the known
NTLFlowLyzer faults (E11, E12) and the CICFlowMeter-family splitting faults (D2, E7, G2).

## Reproducing from the released pcaps (one file)

`PCAPs/Pretraining/pretraining_part001.zip` (sha256
80cab63f91bd4f342c15838df4ba26d238dd7ea32d75d17ad18f83782151306e) holds `pcap100`, the capture
behind `pcap100.csv`: the CSV's first timestamp, 2025-09-10 23:54:55.074565, is the pcap's first
packet (1757562895.074565, 03:54:55 UTC) at UTC-4: the CSV is in US Eastern daylight time, York's
local time, as F1 expects (local time of the extracting machine). NTLFlowLyzer writes local time
too, so our reruns on a machine in Finland (EEST, UTC+3) are 7 h ahead of the release; an earlier
version of this note called that UTC-7. 394,739 packets, 525.9 s, rotated by size
(100 MB). The dataset page and data dictionary name the extractor NetFlowLyzer
(github.com/ahlashkari/NetFlowLyzer), a bundle whose NTLFlowLyzer is the standalone d99cd53 with
print statements changed; column names make flowlint (and Hasan) call it NTLFlowLyzer. Neither
document describes how the pcaps were turned into flows. Tools: NTLFlowLyzer d99cd53 (24 Python
files byte-identical to the source), Zeek 6.0.4, tshark 4.6.9, dpkt 1.9.8.

**The public code reads nothing from the released pcaps.** They are Linux cooked captures (SLL2,
link type 276), every packet AWS Traffic Mirroring VXLAN (UDP 4789) to the capture host
10.10.50.208. NTLFlowLyzer parses each packet as Ethernet and finds 0 IP packets. Its VXLAN code
(`vxlan_ip`) decapsulates only when the peer address starts with "10.0.", and the mirror sources
here are 10.10.x.x.

**The capture contains a mirroring loop.** The capture host answers mirrored packets with ICMP
port unreachable (nothing listens on 4789; 104,401 packets are outgoing from it). Those replies
cross a mirrored interface, are mirrored back as VXLAN, and are answered again, up to 7 levels deep
(`cpacket2026_vxlan_decap_ntl.py` output): 103,375 ICMP-quoted copies of real packets beside
186,175 directly mirrored ones. Within the file there is no sign of merging: one interface (2;
16 packets on 1), one timestamp step back of 1 us, 15 frames seen twice within 1 ms
(`cpacket2026_merge_artifacts.py`). File rotation explains little: 112 TCP connections start
mid-stream in the first 5 s, 494 are still open in the last 5 s, and Zeek sees only 33
connections with a FIN and no SYN.

**Inferred decapsulator.** `cpacket2026_vxlan_decap_ntl.py` applies NTLFlowLyzer's own VXLAN logic
to SLL2 input without the "10.0." filter; `--icmp` also follows its ICMP branch
(`eth.data.data.data.data.data.data`), which decapsulates the VXLAN packet quoted inside an ICMP
error as if it were traffic. Public d99cd53 on the output, `max_flow_duration` 300 (F3 of the
release), `activity_timeout` 300:

| | Released CSV | A: no ICMP, 3600 s | A: no ICMP, 300 s | B: ICMP branch, 300 s | C: B + non-VXLAN kept | E: C, idle 60 s, depth <= 4 |
|---|---|---|---|---|---|---|
| rows | 83,202 | 60,436 | 60,666 | 82,929 | 83,168 | 83,197 |
| F3 longest / 99.99th pct | 300.0 / 294.0 s | 524.9 / 516.7 s | 300.0 / 294.0 s | 300.0 / 294.0 s | 300.0 / 294.0 s | 300.0 / 294.0 s |
| D1 timeout splits | 2 | | 2 | 2 | 2 | 2 |
| D2 SYN retries split off | 30,158 | 16,102 | 16,103 | 30,123 | 30,123 | 30,162 |
| E7 cut at first FIN | 10,540 | 2,350 | 2,350 | 10,535 | 10,562 | 10,531 |
| E8 final ACK split off | 285 | 277 | 277 | 230 | 285 | 285 |
| E11 one-packet flows | 19,692 | 22,093 | 22,094 | 19,611 | 19,687 | 19,687 |
| G2 within 0.1 s | 9,318 | 1,405 | 1,407 | 9,359 | 9,429 | 9,311 |

With B, 82,791 of the 83,202 released rows (99.5%) have a row at the same 5-tuple and start time
(`cpacket2026_missing_rows.py`). Of the 411 without one (`cpacket2026_residual.py`), 249 have no row
on their 5-tuple in either direction, and all 249 have the capture host 10.10.50.208 as an
endpoint: B dropped the 1,692 outer packets that are not VXLAN, which NTLFlowLyzer processes as
ordinary traffic. C keeps them (`--passthrough`) and brings all 249 back: 83,030 of 83,202 released
rows (99.8%) match, 77,718 of them with the same packet count. No released row is left without a
row of C on its 5-tuple.

Two more settings follow from the release itself. No gap inside a released flow exceeds 60.000 s
(192 gaps between 59 and 61 s, none above): the idle timeout (`activity_timeout`) was 60 s, not
the shipped 300 s. A connection idle for 66 s is two rows in the release and one in C
(`cpacket2026_one_conn.py`); with 60 s (D), 11 released rows are left unmatched. And C has
27,865 more packets than the release, always in rows the release also has and almost all forward
(`cpacket2026_count_diff.py`), while the pcap holds 27,870 TCP frames that need five or more
decapsulation steps (`cpacket2026_depth_hist.py`). In a SYN flow of one packet and eight loop
copies, the release keeps the copies up to four steps and drops the one at five
(`cpacket2026_frame_depth.py`). BCCC's decapsulation stopped at four levels, by a limit or a
parse failure.

E applies both (`--max-depth=4`, `activity_timeout` 60): **83,197 of the 83,202 released rows have
a row of E at the same 5-tuple and start time, all with the same packet count, and every row of E
has a released counterpart.** The 5 left are lone RSTs from ICMP errors in the mirrored traffic,
not loop copies. A scanner or its router answers an internal host's RST with destination
unreachable (code 10 from 129.153.116.233 and 158.101.164.73, code 1 from 88.218.193.254), quoting
that RST. The release reads the RST quoted in such an error as a TCP packet, directly mirrored or
in the loop's copies, while the inferred decapsulator follows ICMP only where it quotes VXLAN
(`cpacket2026_tuple_frames.py`). On 129.153.116.233:57394 the quoted RST closes the open flow, its
two loop copies become rows, and the real RST 30 ms later becomes a third. The other two are one
row each. The pcap holds 4 such code-10 errors. Not rerun: the rule is that any ICMP-quoted
packet is read as traffic, and E with that rule added should match all 83,202.

Settings recovered from the release, none of them in its documentation: VXLAN decapsulated from
SLL2 with the capture host as `vxlan_ip`; ICMP errors unwrapped and their quoted packets read as
traffic, to four levels; the capture host's own packets kept; `max_flow_duration` 300 s;
`activity_timeout` 60 s.

The capture host's own traffic in `pcap100.csv`, all labelled Benign:

| Pair | Rows | What it is |
|---|---|---|
| 10.10.50.144 -> 10.10.50.208:22 | 106 | SSH sessions to the capture host |
| 10.10.50.208 -> 3.5.253.224:443 | 15 | an Amazon S3 address (by its range; uploads, presumably of the captures) |
| 10.10.50.208 -> 169.254.169.254:80 | 8 | the EC2 instance metadata service |
| Internet hosts -> 10.10.50.208 | the rest | scans of the capture host itself |

NTLFlowLyzer's `vxlan_ip` only selects packets to decapsulate; nothing in it or in the dataset's
documentation removes the capture host's own packets. The "10.0." prefix would have decapsulated
nothing here, so BCCC's build or configuration differs at least there (probably the prefix);
it is not public.

**One flow, packet by packet.** 15.156.215.7:443 -> 10.10.20.164:48278 has 6 packets in the pcap
(ICMP nesting 0: frames 2905, 2906, 2913, 2914, 2917, 2918) and 8 copies quoted in ICMP errors
(nesting 1-2), each a few microseconds after its original. The release has two rows, 10 packets
(8 forward, 5 FIN) and 4 packets (1 FIN, no SYN): 14 = 6 + 8. Without the copies (A) the same
connection is 4 + 2 = 6 packets. The second released row is an E7 row made of copies.

So the released CSVs count the capture's own ICMP echo of the mirror stream as traffic. Most of
E7, D2 and G2 in this file comes from that (A against B), and the rest of the faults (E11, E12,
no UDP or IPv6) from the extractor. In the CSV the copies appear only as higher shares of checks
that already fire: a FIN count above 2 is on 388 released rows and on 0 without the copies, but on
0.99% of BCCC-CIC-IDS2017's TCP rows (NTLFlowLyzer, no mirroring) and 4.7% of Engelen et al.'s
CIC-IDS2017, so it is no CSV check (`cpacket2026_dup_tell.py`).

Also in the release: 3,026 of the 689,400 rows in the 97 files have the capture host 10.10.50.208
as an endpoint (its own TCP traffic, labelled Benign), and 101 rows use a tunnel or flow-export
port (4789, 6081, 2055, 4739, 9995, 6343).

After the release, NTLFlowLyzer (1fa4253) and NetFlowLyzer (8d87507) fixed E11's cause on
2026-12-23 ("Fix IAT features": a direction with one packet gets an empty list); the released CSVs
are not regenerated.

## Two more files, from Training

Run E's pipeline on two Training files, chosen without looking at their rows beyond the label
column. Members are read from the zips with HTTP range requests (`cpacket2026_zipget.py`), so a
1 GB part need not be downloaded for one file.

| | pair 2 | pair 3 |
|---|---|---|
| pcap | `training_part001.zip` (sha256 7946ae5a…3fc), `from-Monday-Sep-15-2025-13pm/bccc-cpacket-capture-batch-2.pcap` (sha256 845718891896…259c) | `training_part529.zip`, `…/bccc-cpacket-capture-batch-2.pcap6226` (sha256 0a1203a85309…fcd) |
| CSV | `CSV-training_part001.zip` (sha256 a2eb8956…fdc), the same name + `.csv` (sha256 022f68137a6e…fd8) | `CSV-training_part010.zip`, the same name + `.csv` (sha256 43668797458e…bbb) |
| captured | 2025-09-15 | 2025-09-23 04:19:04-04:19:07 UTC (3.4 s) |
| released rows | 9,719, all Benign | 5,721: 5,711 Benign, 10 `SYN Flood - hping3` |
| run E (depth 4, capture host kept, idle 60 s) | 9,719 matched, 1 with 2 packets fewer in ours; 1 extra row | 5,717 matched, 189 with more packets in ours (none fewer); 76 extra, 4 released unmatched |
| exact with | `activity_timeout` 300 s | decapsulation depth 1, capture host's own packets dropped |
| exact result | 9,719 of 9,719, same packet counts, 0 extra | 5,721 of 5,721, same packet counts, 0 extra |

Pair 2 was meant to be an attack file. The picker compared the last column with "Benign" and the
CSVs end lines with CRLF, so every row counted as an attack. All of `CSV-training_part001.zip` is
Benign (578 CSVs, 6,318,043 rows). Pair 3 was found by sampling every 100th CSV of parts 2-30
(`cpacket2026_zipsample.py`): attacks start in part 10, at a few rows per file.

**Pair 2: a longer idle timeout.** The one row left by run E is the capture host's own HTTPS
session to 52.95.190.20 (Amazon S3). The server sends its FIN, the capture host never closes, and
a keepalive pair follows 60.288 s later. With 60 s that is two rows, and the release has one row
of 66.4 s. In `pcap100` the release splits three sessions of the same kind at 60.117, 60.302 and
60.326 s. NTLFlowLyzer captures in one thread in file order, so the two files were not extracted
with one idle timeout: Pretraining with 60 s, this Training file with more than 60.288 s. The
shipped 300 s reproduces it exactly. The 51 rows with the capture host as an endpoint (SSH from
10.10.50.144, S3 and EC2 sessions, a scan of port 5182) are all labelled Benign, as in
Pretraining.

**Pair 3: one decapsulation level, and the capture host filtered.** With run E's settings ours
has more packets, mostly forward: the copies quoted in ICMP errors. Without any ICMP-quoted packet
the release has more (215 rows). Depth 1 matches every released row, and leaves 8 rows of ours,
all with the capture host as an endpoint (5 S3 uploads to 52.95.145.236, one of 796 packets, SSH
from 10.10.50.144, HTTPS). The release has no row with the capture host in this file. So a third
setting: ICMP-quoted packets read one level deep, and the capture host's own traffic removed.

**The SYN flood rows have no SYN.** The 10 `SYN Flood - hping3` rows are one packet each, RST+ACK
from 45.125.4.16 to 10.10.20.208:80. The file has no SYN to 10.10.20.208 and no SYN-ACK from it
(the victim sends 2 packets in the whole file). They are the attacker's kernel resetting SYN-ACKs
it never asked for, the tail of a flood that is not in this 3.4 s file: labelled by address, not
by what the rows hold. In the parts sampled (197 CSVs, 1,757,988 rows), 934 rows (0.05%) are
attacks, at most a few hundred in a file.

**Why four levels (pcap100).** Not the packet length: the innermost TCP header is complete at every
level, 1 to 7 (`cpacket2026_depth_len.py`). The length explains where the loop stops: each level
adds 78 bytes (ICMP header and quoted IP, outer UDP, VXLAN, inner Ethernet), frames end at 646
bytes (576, the most Linux quotes in an ICMP error, plus 50 of VXLAN and 20 of SLL2), and level 7
is the last that fits. The outer TTL shows the loop: every error the capture host sends is captured
leaving it (TTL 64, level k) and again as mirrored back (TTL 254, level k + 1), and the counts chain
exactly (42,823 TTL-64 frames at level 1, 42,823 TTL-254 frames at level 2, and so on). Four is
the limit of BCCC's parser, not of the packets; NTLFlowLyzer's ICMP branch is a fixed chain of
`.data` attributes.

**Against Zeek.** `flowdiff.py` (in the repository root, below) compares pair 3's release with Zeek
6.0.4 run on the raw pcap (Zeek decapsulates VXLAN itself). Its clock offset finds the release at
UTC-4. 5,676 rows match, 5,457 with the same packets; 207 released rows have more (the ICMP-quoted
copies, which Zeek does not read as traffic); 41 released rows lie inside a Zeek connection
(NTLFlowLyzer's FIN and RST splits). Of Zeek's 1,001 connections with no released row, 652 are
the VXLAN outer flows, 331 the ICMP errors of the loop, 6 the capture host's HTTPS sessions.

**Readable from the CSVs alone (F6).** The new check `inferred_idle_timeout` bounds the idle
timeout by the largest packet gap inside a row and the smallest gap at which an unclosed
connection was split. `pcap100.csv`: [59.988, 60.117] s. Pair 2's CSV: at least 60.288 s. The two
together report the inconsistency (see the README).

## Candidate checks (parked, not implemented)

- C-group `capture_infrastructure`, CSV: rows on tunnel and flow-export ports, and an endpoint
  holding an outsized share of rows, as info; fire only with the sensor address given
  (`--sensor`, as `--rt-list` gives red-team addresses), on rows with the sensor as an endpoint.
  Users rarely know the sensor address; dataset authors do, and should run it before release.
- Zeek-side (`checks_zeek/`): ICMP type 3 from a host to the VXLAN sources it receives from, the
  mirroring loop above. Needs a baseline on clean Zeek runs.

## Method note

Again two extractions of the same traffic, compared: the release against public code on the
released pcaps, with Zeek on the same pcap as the reference for what the capture holds. The checks
said where to look (E7, G2, D2 above the extractor's own level); the comparison found the cause.
Any dataset that ships its pcaps can be checked this way by its users; `flowdiff.py` does the
row-by-row part for any two extractions, and Zeek's `conn.log` is the extraction to start from.
The user should not have to: a release that ships its extractor settings per file, its
preprocessing code and a Zeek `conn.log` per pcap can be checked without reverse engineering.
