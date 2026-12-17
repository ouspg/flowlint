# explore/

Scripts written along the way: prototypes of checks, groundwork for a registration, and
analyses run after a registered prediction missed. None of them is part of flowlint's report.
They are kept so that what was tried, and how each check was first worked out, can be seen.
Each script's docstring says what it does and how to run it. Older docstrings use the fault
catalog's numbering (C2, C13 and so on); `../CHECK_IDS.md` maps those to the check IDs.

**Prototypes of the generic checks.** Each became a check in `checks_generic/` in v4:

| Script | Became |
|---|---|
| `family_diff.py` | G1 address_family |
| `split_gap.py` | G2 split_gap |
| `ecn_order.py` | G3 ecn_order |

**Level 2 (osf.io/qtynj).** `l2_score.py` applies the registered rules to `l2flags.py`'s
outputs. `l2_appendix_fin.py` was written after the registered prediction K1 missed. It tries
four variants of the split flag against Engelen et al.'s Table I on CIC-IDS2017 as released.
The one that matches requires the row to start within 5 s of the earlier row's end (slowloris
0.6% against 1.5%, Slowhttptest 7.2% against 7.1%). The variants that need a FIN cannot work
there, since CICFlowMeter V3's FIN count is broken. v4's split flag kept the 5 s condition.

**Groundwork for osf.io/tbrxe, part B.** Before registering how released CSV rows would be
matched to Zeek's connections, `csvclock.py` and `ambig.py` measured how far the released files'
timestamps allow it. `csvclock.py` reports timestamp formats and hours per file. `ambig.py`
reports how often the matching key fits more than one row.

**Extractor comparisons.** `fmn_vs_zfm.py` compares Flow::Meter with zeek-flowmeter field by
field on one capture. Its mapping was the draft of the one frozen in osf.io/tbrxe.
`zfm_ntlsim.py` rewrites zeek-flowmeter output the way NTLFlowLyzer would have written the
same traffic, so that flags that depend on rows can be tested without running NTLFlowLyzer.

**After v4.1, exploratory and not registered.** `hdr_bound.py` looks for header lengths no
packet can have. Its predictions were committed before the run, and `hdr_bound.md` has the
results and where the values come from (a jnetpcap race; in CIC-DDoS2019, the victim's address
read as a header length). It became E13 impossible_header_length in v4.2. `row_rules.py`
checks arithmetic every flow row must satisfy: min <= mean <= max, sizes never negative or
wrapped around, the smallest TCP packet, forward plus backward packets equal to the total.
`self_rows.py` looks for extractors that put both sides of a host's traffic with itself on one
side. Its test capture is `captures/canaries/selfzero` in flowlint-repro.

**After v4.2, exploratory and not registered.** `label_keys.py` counts connection keys whose
rows carry different labels within a day, after Gong et al.'s FlowTrace-IDB audit, and sorts
them into split rows, attacks only, reversed benign rows and the rest. It reads the per-row dump
of `l2flags.py --dump`. Its development data, predictions (committed before the run) and
results are in `label_keys.md`. `label_keys_zeek.py` checks the classes against Zeek's
connections where the captures are at hand.
