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
| E11 iat_timestamp | fire, 50-80% | fire, 29.5% (one-packet flows) | fires; share outside the range |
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
look like connections cut at the first FIN (this build cuts there, not after the FIN exchange as
the d99cd53 build E8 describes); G2 14.9% of TCP rows start within 0.1 s of the previous row's end
on their 5-tuple; F3 flow timeout 300 s; F1 local time without a zone; H5/H7 the files went
through pandas. Answer to the question asked: a December 2026 release still carries the known
NTLFlowLyzer faults (E11, E12) and the CICFlowMeter-family splitting faults (D2, E7, G2).
