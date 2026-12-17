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

Run 2026-12-17 on the desktop (l2flags and label_keys.py from 8880b52 on the v4.2 tag's view).
Mixed key-days and the classes S / A / R / B, TCP. UDP had no mixed key-day in any input below
except CIC-DDoS2019 (2,607,555 of 40,211,529 UDP key-days, 6.48%, all A).
CIC-DDoS2019 and Liu et al.'s CSE-CIC-IDS2018 ran l2flags one file at a time (it ran out of
40 GB on the whole input), so a split-off row whose previous row is in another file is not flagged.

| Input | Mixed TCP key-days | S | A | R | B | Prediction | |
|---|---|---|---|---|---|---|---|
| CIC-DDoS2019 | 66,856 of 5,899,393 (1.13%) | 1 | 66,855 | 0 | 0 | more UDP than TCP; A largest; S, R > 0 | miss (R 0) |
| CSE-CIC-IDS2018 (Thuesday-20-02) | 91 of 2,972,511 | 52 | 0 | 39 | 0 | S > 0 and R > 0 | hit |
| Liu et al., CIC-IDS2017 | 11,866 of 810,650 | 3 | 11,407 | 431 | 25 | S < 100; benign rows in R < 1,000 (441); A in the thousands | hit |
| Liu et al., CSE-CIC-IDS2018 | 75 of 30,649,504 | 1 | 4 | 0 | 70 | S, R < 1% | miss (S 1.3%) |
| BCCC-CIC-IDS2017 | 11,467 of 686,421 | 4 | 11,463 | 0 | 0 | S > 10% | miss |
| InSDN | 50 of 95,356 (0.05%) | 0 | 50 | 0 | 0 | under 1% | hit |
| CIPMAIDS2023-1 | 4,954 of 170,557 (2.90%) | 14 | 4,940 | 0 | 0 | under 1% | miss |
| CIPMAIDS2023-2 | 4,954 of 170,335 (2.91%) | 14 | 4,940 | 0 | 0 | under 1% | miss |
| CRCDDoS2022 | 0 of 1,504,339 | | | | | under 1% | hit |
| LSPR23 | 0 of 3,718,295 | | | | | under 0.1% | hit |
| LSPR24 | 0 of 4,921,533 | | | | | under 0.1% | hit |
| TRUSTLab | 0 of 3,157,606 | | | | | none | |
| HIKARI-2021 | n/a: no rows with addresses in the view | | | | | none | |
| B smallest where 100+ mixed key-days | Liu CIC-IDS2017: B 25 > S 3; BCCC, CIPMAIDS, CIC-DDoS2019: B 0 | | | | | | miss (Liu) |

Notes, after the run:

- BCCC (miss): NTLFlowLyzer's split-off final ACKs are there (the paper's web-attack rows), but
  BCCC labels them with their connection's attack, so the labels do not mix. S needs a labeller
  that disagrees with the split; a split flag with matching labels is the paper's level-2 case.
- CIPMAIDS2023-1, -2 (miss): all A, 4,852 of them GoldenEye with Hulk, one attacking port used by
  successive attacks as in CIC-IDS2017's Wednesday. Reuse, not a fault; the 1% bound ignored A.
- Liu et al.'s CIC-IDS2017 keeps a little R (441 benign rows, 211 key-days on DDoS) and 143
  key-days of benign with "Infiltration - Portscan"; B (25) outnumbers S (3), so the B prediction
  misses on an input where both are tiny.
- TRUSTLab: every TCP and UDP row has a key of its own (3,157,606 rows, keys and key-days), as an
  extractor without a timeout would write; nothing can mix.
- LSPR23, LSPR24: labels 0 and 1; no key mixes, so the benign vocabulary did not matter.
- CSE-CIC-IDS2018: only the one file with addresses, a single day; S and R are there, small.
- CIC-DDoS2019 (more UDP than TCP and A largest hit; R misses): every mixed key-day is A, on TCP
  (syn with tftp and udp-lag) and UDP (reflection attacks in turn, such as dns with snmp). The 18
  files follow one another in time without overlap, and no flow (key and start time) is in two
  files: one 5-tuple reused by successive attacks, not copied rows. The S key-day is one, mssql
  with udp. No benign row is on a mixed key-day.
- Liu et al., CSE-CIC-IDS2018 (miss by one key-day: S is 1 of 75, 1.3%): their relabelling leaves
  almost nothing. 70 key-days are B, benign with ftp-bruteforce (60) or ssh-bruteforce (10),
  benign rows running the same way as the attack rows; 4 are A (web attacks on one key); none R.
  The 75 is too few for the B-smallest prediction, which needs 100.

Checked against Zeek's connections (`label_keys_zeek.py`, same captures as CIC-IDS2017; Liu et
al.'s times as given, BCCC's 4 h off, found by trying whole hours):

- Liu et al., CIC-IDS2017 (95% of the rows of mixed key-days match one connection): every
  matched benign row of R (296 of 441) runs opposite to Zeek's originator, as in the release they
  corrected, but none shares its connection with attack-labelled rows: what is left are whole
  attack connections written from the victim and labelled BENIGN. In all 11,407 A key-days each
  connection carries one label.
- BCCC (96%): no R. In all 11,463 A key-days each connection carries one label; 1,479 attack rows
  run opposite to Zeek's originator but keep their attack label.
