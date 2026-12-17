# label_keys.py: predictions, then results

Exploratory and unregistered (post-v4.2). Idea and known answer from Gong et al.'s FlowTrace-IDB
audit (MILCOM 2026, doi:10.1109/MILCOM67113.2026.11820239, code at
github.com/gongwolf/FlowTrace-IDB): public CSV keys (undirected 5-tuple and protocol) whose rows
carry more than one label. `label_keys.py` counts them within one day and sorts them into S
(split rows), A (attacks only), R (reversed benign) and B (the rest); its docstring has the
definitions. Input: the per-row dump of `l2flags.py --dump` from the v4.2 tag.

## Development data: CIC-IDS2017 (2026-12-17, before the predictions)

Reproduction of Gong et al.'s Table III on the release as published (labelled CSVs, TCP and UDP
rows, rows with a NaN or infinite rate dropped as in their input): 29,336 mixed-label TCP keys,
795,312 keys, UDP 999,476 rows, 289,197 keys and none mixed, as in their
`results/flow_construction_audit/cicids2017_by_transport_summary.csv`. The rest matches too
(1,826,505 TCP rows, 543,460 fragmented keys) once rows identical in every column, Flow ID and
timestamp included, are kept once: 199 TCP rows and no UDP ones. Their input file is not in the
repository; dropping NaN or infinite rates and exact duplicates reproduces it. Their keys span the week; most mixed ones join Wednesday's DoS and Friday's DDoS
through one NAT address and port.

`label_keys.py`, all rows, within a day:

| | TCP key-days mixed | S | A | R | B | benign rows in R |
|---|---|---|---|---|---|---|
| As released | 35,900 of 811,167 | 4,033 | 8,415 | 23,443 | 9 | 35,107 |
| Engelen et al.'s correction | 11,513 of 819,340 | 3 | 11,235 | 242 | 33 | 248 |

S: closing rows split off at the first FIN and labelled BENIGN (FTP-Patator, web attacks). R:
attack connections written from the victim to 172.16.0.1, about 9 packets each, inside the
attack window, labelled BENIGN (19,779 key-days on Friday's DDoS). A: one NAT port reused by
Wednesday's successive DoS attacks, not a fault. The correction removes S and R and leaves A.
Timestamps without AM/PM make the order within a day unreliable, so no class uses it.

Checked against Zeek's connections for the same captures (`label_keys_zeek.py`, `label_keys.py
--rows`, bmatch.py's matching rule, 2026-12-17; 69% of the rows of mixed key-days match one
connection): every matched benign row of R (27,386) runs opposite to Zeek's originator, and
22,082 of them share their connection with attack-labelled rows; every matched attack row runs
as Zeek's originator does. In all 8,415 A key-days each connection carries one label: separate
connections reusing a port, not one connection split between labels.

## Predictions (committed before any other input was run)

Inputs: every labelled input of the paper's verdict figure with addresses, l2flags options as
in the v4.2 runs. CIC-IDS2017 as released and Engelen et al.'s are development data, above.

| Input | Prediction |
|---|---|
| CIC-DDoS2019 (V3-like build) | more mixed UDP key-days than TCP (Gong et al.: 25,437 mixed UDP keys in a sample); A the largest class; S and R > 0 on TCP |
| CSE-CIC-IDS2018 (only Thuesday-20-02 has addresses) | S > 0 and R > 0 on TCP, as in CIC-IDS2017 (same V3 line) |
| Liu et al., CIC-IDS2017 | S < 100 key-days and benign rows in R < 1,000, as in Engelen et al.'s; A of the same order as Engelen et al.'s (thousands) |
| Liu et al., CSE-CIC-IDS2018 | S < 1% and R < 1% of its mixed TCP key-days |
| BCCC-CIC-IDS2017 (NTLFlowLyzer) | S > 10% of mixed TCP key-days (split-off final ACKs are rows of their own) |
| InSDN, CIPMAIDS2023-1, -2, CRCDDoS2022 (V4 or Python port, labels by host and time) | mixed key-days under 1% of key-days on each protocol |
| LSPR23, LSPR24 (labels by address) | mixed key-days under 0.1% of key-days |
| TRUSTLab, HIKARI-2021 | no prediction (labelling not known) |
| Every input | B the smallest class wherever there are 100 or more mixed key-days |

## Results

To be filled in after the run.
