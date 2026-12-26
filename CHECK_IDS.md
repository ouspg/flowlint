# Check identifiers: v1-v3 (C1-C27, by file) to v4 (by type)

v4 numbers checks by type: F fingerprint, C capture, D flow definition, V coverage
(traffic missing), E extractor error, H file handling, G generic (v4, extractor-
independent). The old C-numbers were file numbers; a file could hold several
checks. Files are renamed by their first check; the identifier belongs to the check.

| Old | Check | New |
|---|---|---|
| C1 | ipv6_present | V1 |
| C2 | ipv6_zero_flags | E1 |
| C3 | ipv6_protocol_0 | E2 |
| C4 | infinite_rates | E10 |
| C5 | offload_frames | C1 |
| C6 | inferred_flow_timeout | F3 |
| C6 | timestamp_resolution | F4 |
| C7 | file_boundaries | C4 |
| C8 | timeout_splits | D1 |
| C9 | flow_id_order | F5 |
| C10 | disordered_input | C2 |
| C11 | ipv4_frames_as_ipv6 | E3 |
| C12 | unsupported_traffic | V4 |
| C13 | split_after_first_fin | E7 |
| C13 | split_after_fin_exchange | E8 |
| C13 | split_syn_retries | D2 |
| C14 | tcp_flag_counts | E6 |
| C15 | single_packet_flows_missing | V5 |
| C15 | first_packet_twice | E9 |
| C16 | time_and_length_units | F2 |
| C17 | post_processing | H1 |
| C18 | timestamp_format | F1 |
| C19 | csv_format | H2 |
| C19 | spreadsheet_row_cap | H3 |
| C19 | rows_dropped_by_reader | H4 |
| C20 | timestamps_out_of_range | C3 |
| C21 | icmp_missing | V2 |
| C22 | ipv6_milliseconds | E4 |
| C23 | ipv6_udp_header_length | E5 |
| C24 | post_processing_tools | H5 |
| C24 | pandas_index | H6 |
| C24 | number_rewritten | H7 |
| C25 | udp_present | V3 |
| C26 | iat_timestamp | E11 |
| C27 | time_in_features | E12 |
| z01 (Zeek logs) | file_boundaries | C4 |
| z02 (Zeek logs) | capture_loss | C5 |
| z03 (Zeek logs) | direction_guessed | D3 |
| (new in v4) | address_family | G1 |
| (new in v4) | split_gap | G2 |
| (new in v4) | ecn_order | G3 |
| (new in v4.2) | impossible_header_length | E13 |
| (new after v4.2) | flag_columns_permuted | E14 |
| (new after v4.2) | inferred_idle_timeout | F6 |
