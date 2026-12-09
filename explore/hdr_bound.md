# hdr_bound.py: results

Exploratory run of `hdr_bound.py` (predictions committed in 6dfa905, before the run; the
NTLFlowLyzer column name added in e152c1f after BCCC came out n/a) on every input of the paper's
verdict figure, 2026-12-09. Row-directions: a flow counts once per direction it fails.

| Input | Prediction | Result | |
|---|---|---|---|
| CIC-DDoS2019 (03-11, 01-12) | at least 1 M forward negatives a day; at least 80% of them address-shaped or -1 a packet; over 99% of impossible rows attacks | 1,436,148 and 7,343,100 forward negatives; 2,881,369 address-shaped and 5,334,150 at -1 a packet (94%); 13,089,973 impossible row-directions, 802 of them benign (99.994% attacks) | hit |
| CIC-IDS2017 as released | negatives in the tens, at most a few address-shaped, over-bound below 0.01% | 35 forward and 22 backward negatives, 4 address-shaped; 8 over-bound; all 65 benign | hit |
| CSE-CIC-IDS2018 | none | clean | |
| Engelen et al., CIC-IDS2017 | clean | clean | hit |
| BCCC-CIC-IDS2017 (NTLFlowLyzer) | clean | clean | hit |
| CIPMAIDS2023-1, -2 (V4) | clean | clean | hit |
| InSDN (Java build) | clean | clean | hit |
| LSPR23, LSPR24 | clean | clean | hit |
| TRUSTLab | clean | clean | hit |
| zeek-flowmeter (both test sets) | clean | clean | hit |
| CIC-IoT2023 | n/a | n/a | hit |
| LycoS, CIC-IDS2017 Monday | clean | n/a: no header-length column | miss (prediction) |
| Liu et al., CIC-IDS2017 and CSE-CIC-IDS2018 | clean | fire: 781 and 27,548 row-directions, negative by a few bytes a packet (-0.1 to -3), none address-shaped, mostly benign | miss |
| CRCDDoS2022 | clean | fire: 188 row-directions, tens of kilobytes a packet or a header on a direction with no packets; labels such as `1.62E+15` | miss |

Test captures (`captures/canaries/synth5/canary.pcap` in flowlint-repro, re-extracted
2026-12-09): V3 50d668d, stock V4 (IPv6 on, and with the IPv6 fixes), the three Huang builds,
the Python port 0.5.0, NetFlowMeter and, added after the run, the Engelen/Liu fork at its last
commit before Huang et al. (helene-huang/CICFlowMeter 4dd5319): all clean. Argus, nfstream and
Zeek: n/a (no header-length column). The canaries mixed into the MAWI slice (synth4) were not
rebuilt.

## Reading

- The address fingerprint and the label it carries are CIC-DDoS2019's alone. There the
  forward header length holds the destination address, the destination is the victim, and
  the victim is the label. Impossible values mark 18.6% of attack rows (13.09 M of 70.31 M)
  against 0.7% of benign rows (802 of 113,828); 4.1% of attack rows carry the address itself.
  Dropping the address columns does not remove it.
- CIC-IDS2017's 65 rows are another fault: large negatives, several just above -2^28 and
  -2^29, all benign; the 4 address-shaped ones are within what the loose fit matches by chance.
- Liu et al.'s negatives are small and not reproduced on the canaries by the fork's code at
  4dd5319, whose header totals only add jnetpcap's per-packet header lengths. Which commit made
  their releases is not known.
- CRCDDoS2022's rows fit the column shift already reported for it (spreadsheet handling): the
  header fields hold other columns' values. The check catches such shifts as well.
- Side find in the fork at 4dd5319: `PacketReader.java:247` sets an IPv6 UDP packet's header
  length from the TCP header object.
