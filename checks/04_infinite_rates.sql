-- Rates divided by a zero duration: Infinity/NaN in Flow Bytes/s or Flow
-- Packets/s (classic in CIC-IDS2017's released CSVs). Huang et al.'s fork writes a
-- negative placeholder (-1) for zero-duration flows instead: info, not a fault,
-- as long as every negative rate sits on a zero-duration row. A negative rate on
-- a row with a positive duration is a real fault; a negative duration is a
-- different one (see 10_negative_duration.sql).
with r as (
  select count(*) n,
         count(*) filter (where isnan(flow_bytes_s) or isnan(flow_pkts_s)) nan,
         count(*) filter (where isinf(flow_bytes_s) or isinf(flow_pkts_s)) inf,
         count(*) filter (where (flow_bytes_s < 0 or flow_pkts_s < 0) and duration_us = 0) placeholder,
         count(*) filter (where (flow_bytes_s < 0 or flow_pkts_s < 0) and coalesce(duration_us, 1) <> 0) negative,
         count(*) filter (where duration_us = 0) zero,
         count(flow_bytes_s) + count(flow_pkts_s) has
  from f)
select 'infinite_rates',
       case when has = 0 then 'n/a'
            when nan + inf + negative > 0 then 'fire'
            when placeholder > 0 then 'info' else 'clean' end,
       nan + inf + negative + placeholder, n,
       printf('rates over a zero duration: NaN %d, infinite %d; negative placeholder on zero-duration rows %d; negative rate with a nonzero duration %d; duration 0 in %d rows',
              nan, inf, placeholder, negative, zero)
from r;
