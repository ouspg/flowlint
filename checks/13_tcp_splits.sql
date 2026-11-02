-- Connections split into several flows, found as small later flows (at most 4
-- packets) on an already-seen TCP 5-tuple, separated by whether they carry a SYN:
-- * split_after_first_fin (no SYN): CICFlowMeter before Engelen et al.'s fixes
--   (WTMC 2021, "TCP appendices") ends a flow at the first FIN, so the closing
--   packets (ACK + FIN) become a separate flow with the same label. When the SYN
--   counter is broken (14_tcp_flag_counts fires) every small later flow counts.
-- * split_syn_retries (SYN): lines that end a flow on RST (Engelen and later)
--   make each SYN->RST retry on the same 5-tuple its own flow, fragmenting scan-
--   and beacon-like traffic. A choice of flow definition rather than a bug, but it
--   changes flow counts and per-flow features.
-- Calibration (% of TCP rows, after-first-FIN / SYN retries): CIC-IDS2017 as
-- released 27.8 / 3.9 (SYN counter broken: 31.7 counted), Engelen et al.'s
-- corrected version 1.0 / 1.2, LS23PR 0.7 / 1.1, LSPR24 2.4 / 10.9, an internal capture
-- with our Engelen-lineage build 0.6 / 18.5.
-- Flows starting in the same second are ordered largest first (the connection
-- before its fragments), then by a row hash, so that reruns agree.
with t as (
  select ts, syn, coalesce(fwd_pkts, 0) + coalesce(bwd_pkts, 0) pkts, duration_us, hash(f) h,
         least(src_ip || '#' || src_port, dst_ip || '#' || dst_port)
           || greatest(src_ip || '#' || src_port, dst_ip || '#' || dst_port) k
  from f where proto = 6 and src_ip is not null),
r as (select *, row_number() over (partition by k order by ts, pkts desc, duration_us desc, h) rn from t),
s as (
  select count(*) n,
         count(syn) = 0 or avg((syn = 0)::int) > 0.5 flags_broken,
         count(*) filter (where rn > 1 and pkts <= 4) small,
         count(*) filter (where rn > 1 and pkts <= 4 and syn = 0) small_nosyn,
         count(*) filter (where rn > 1 and pkts <= 4 and syn > 0) small_syn
  from r),
v as (select *, case when flags_broken then small else small_nosyn end fin_split from s)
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
from v;
