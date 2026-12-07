-- Connections split into several flows, found as small later flows (at most 4
-- packets) on an already-seen TCP 5-tuple, separated by whether they carry a SYN:
-- * split_after_first_fin (no SYN): CICFlowMeter before Engelen et al.'s fixes
--   (WTMC 2021, "TCP appendices") ends a flow at the first FIN, so the closing
--   packets (ACK + FIN) become a separate flow with the same label. When the SYN
--   counter is broken (E6 tcp_flag_counts fires) every small later flow counts.
-- * split_syn_retries (SYN): lines that end a flow on RST (Engelen and later)
--   make each SYN->RST retry on the same 5-tuple its own flow, fragmenting scan-
--   and beacon-like traffic. A choice of flow definition rather than a bug, but it
--   changes flow counts and per-flow features.
-- * split_after_fin_exchange (no SYN, no FIN, one packet, after a flow with both
--   FINs): NTLFlowLyzer ends a flow once both FINs are seen and tests that on the
--   next packet, so the final ACK of every normal close becomes a flow of its own.
--   Counted out of split_after_first_fin, whose closing packets carry a FIN.
-- Calibration (% of TCP rows, after-first-FIN / SYN retries): CIC-IDS2017 as
-- released 27.8 / 3.9 (SYN counter broken: 31.7 counted), Engelen et al.'s
-- corrected version 1.0 / 1.2, LS23PR 0.7 / 1.1, LSPR24 2.4 / 10.9, an internal capture
-- with our Engelen-lineage build 0.6 / 18.5.
-- Flows starting in the same second are ordered largest first (the connection
-- before its fragments), then by a row hash, so that reruns agree.
with t as (
  select ts, syn, fin, rst, coalesce(fwd_pkts, 0) + coalesce(bwd_pkts, 0) pkts, duration_us, hash(f) h,
         least(src_ip || '#' || src_port, dst_ip || '#' || dst_port)
           || greatest(src_ip || '#' || src_port, dst_ip || '#' || dst_port) k
  from f where proto = 6 and src_ip is not null),
r as (select *, row_number() over w rn, lag(fin) over w prev_fin from t
       window w as (partition by k order by ts, pkts desc, duration_us desc, h)),
s as (
  select count(*) n,
         count(syn) = 0 or avg((syn = 0)::int) > 0.5 flags_broken,
         count(fin) count_fin,
         count(*) filter (where rn > 1 and pkts <= 4) small,
         count(*) filter (where rn > 1 and pkts <= 4 and syn = 0) small_nosyn,
         count(*) filter (where rn > 1 and pkts <= 4 and syn > 0) small_syn,
         count(*) filter (where rn > 1 and pkts = 1 and coalesce(syn, 0) = 0 and coalesce(fin, 0) = 0
                          and coalesce(rst, 0) = 0 and prev_fin >= 2) after_exchange,
         -- v4.1: a lone RST after the FIN exchange is the same split triggered by a reset, not a
         -- final ACK (BCCC-CIC-IDS2017 against Zeek: 216,792 such rows; v4.0 counted them here)
         count(*) filter (where rn > 1 and pkts = 1 and coalesce(syn, 0) = 0 and coalesce(fin, 0) = 0
                          and coalesce(rst, 0) > 0 and prev_fin >= 2) after_exchange_rst
  from r),
v as (select *, case when flags_broken then small else small_nosyn end - after_exchange - after_exchange_rst fin_split from s)
select 'split_after_first_fin',
       case when n = 0 then 'n/a' when fin_split > 0.10 * n then 'fire' else 'clean' end,
       fin_split, n,
       round(100.0 * fin_split / nullif(n, 0), 1)
         || '% of TCP rows look like the closing packets of a connection cut at the first FIN'
         || case when flags_broken then ' (SYN counter broken: counted without the SYN test)' else '' end
from v
union all
select 'split_syn_retries',
       case when n = 0 or flags_broken then 'n/a' when small_syn > 0.05 * n then 'fire' else 'clean' end,
       small_syn, n,
       round(100.0 * small_syn / nullif(n, 0), 1)
         || '% of TCP rows are a retried connection attempt split off as its own flow'
from v
union all
select 'split_after_fin_exchange',
       case when n = 0 or count_fin = 0 then 'n/a' when after_exchange > 0.01 * n then 'fire' else 'clean' end,
       after_exchange, n,
       round(100.0 * after_exchange / nullif(n, 0), 1)
         || '% of TCP rows are the final ACK of a connection, split off after both FINs; '
         || after_exchange_rst || ' more are a lone RST after both FINs'
from v;
