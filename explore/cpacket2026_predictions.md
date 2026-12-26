# BCCC-cPacket-IDS-2026: predictions before opening (post-v4.2, unregistered)

Input: CSVs/Pretraining/CSV-pretraining_part001.zip from
http://bccc.laps.yorku.ca/BCCC-cPacket-IDS-2026/ (965 CSVs, one per rotated
pcap file; downloaded 2026-12-26, sha256 in the run log), members recompressed
as .csv.gz with their bytes unchanged. One zip of 38, chosen as the first; the
question is only whether a December 2026 release still carries known faults.

Written before any CSV was opened; the only things seen are the file names,
the directory listing and Hasan (arXiv:2612.39747), who reports 67.8% epoch IAT
on a 5% sample of the whole release and calls the extractor NTLFlowLyzer
(the dataset page says NetFlowLyzer).

| Check | Prediction | Why |
|---|---|---|
| lineage | NTLFlowLyzer | Hasan; BCCC's other recent releases |
| E11 iat_timestamp | fire, 50-80% of rows | Hasan 67.8%; one-packet flows are common in mirrored cloud traffic |
| E12 time_in_features | fire | the same IAT columns |
| E8 split_after_fin_exchange | fire | BCCC-CIC-IDS2017, NTLFlowLyzer issue #29 still open |
| V1 ipv6_present | fire (no IPv6) | NTLFlowLyzer writes IPv4 only |
| V2 icmp_missing | fire | as V1 |
| V3 udp_present | fire (no UDP) | NTLFlowLyzer d99cd53 writes TCP only; weakest prediction (a newer build may add UDP) |
| E14 flag_columns_permuted | n/a | CICFlowMeter column names only |
| C2 disordered_input | fire if any negative durations | NTLFlowLyzer gives negative durations for a late first packet |
