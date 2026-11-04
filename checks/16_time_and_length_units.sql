-- Which implementation, from the numbers: a lineage fingerprint, not a bug.
-- * Time: Java CICFlowMeter keeps packet times in whole microseconds, so every
--   single gap (Flow IAT Max and Min, in any flow) is a whole number; a float-time
--   implementation (the Python ports) gives fractional microseconds, or reports
--   seconds. Rounding after export can hide a float-time tool; nothing turns Java
--   output fractional (a unit change gives a 0.001 grid instead). Sharper: gaps
--   from subtracting 64-bit float epoch seconds (scapy or Zeek packet times) are exact
--   multiples of the float spacing at the epoch, 2^-22 s = 0.2384... us for
--   2004-2038; only the extractor can produce that (TRUSTLab: 98.5% of gaps).
-- * Length: Java CICFlowMeter's packet lengths are payload bytes (0 for a bare
--   SYN or ACK); Huang et al.'s fix makes them the IP length (a bare TCP segment
--   is 40 bytes); the Python ports use the whole frame (54+ bytes).
-- A dataset whose fingerprint does not match the tool it names was made with
-- something else, or post-processed.
with two as (select flow_iat_max x, duration_us d from f where flow_iat_max > 0
             union all
             select flow_iat_min, duration_us from f where flow_iat_min > 0),
tcp as (select pkt_len_min m from f where proto = 6 and pkt_len_min is not null),
v as (select (select count(*) from two) n2,
             (select avg((x <> floor(x))::int) from two) frac,
             (select avg((abs(x / 0.2384185791015625 - round(x / 0.2384185791015625)) < 1e-6
                          and x <> floor(x))::int) from two) f64,
             (select median(d) from two) med_d,
             (select count(*) from tcp) nt,
             (select avg((m = 0)::int) from tcp) zero_min,
             (select quantile_cont(m, 0.01) from tcp) p01)
select 'time_and_length_units',
       case when n2 < 100 and nt < 100 then 'n/a' else 'info' end,
       null, n2 + nt,
       printf('time: %s; packet lengths: %s',
              case when n2 < 100 then 'too few flows with a gap'
                   when med_d < 1 and frac > 0.5 then printf('seconds as floats (median duration %.4g)', med_d)
                   when f64 > 0.5 then printf('gaps are multiples of 2^-22 s on %.0f%% of single gaps: subtracted float epoch seconds (an extractor that keeps packet times as doubles, such as the scapy port or Zeek; Java CICFlowMeter keeps integer microseconds)', 100 * f64)
                   when frac > 0.5 then printf('fractional microseconds on %.0f%% of single gaps (float-time implementation, not Java CICFlowMeter)', 100 * frac)
                   else printf('whole microseconds (%.1f%% fractional; Java CICFlowMeter-like)', 100 * frac) end,
              case when nt < 100 then 'too few TCP rows'
                   when zero_min > 0.05 then printf('payload bytes (minimum 0 on %.0f%% of TCP rows; Java CICFlowMeter-like)', 100 * zero_min)
                   when p01 >= 54 then printf('whole frames, 1st percentile of TCP minimum %d bytes (Python-port-like)', p01::int)
                   when p01 >= 40 then printf('IP lengths, 1st percentile of TCP minimum %d bytes (Huang et al.''s packet-length fix)', p01::int)
                   else printf('unclear (TCP minimum 0 on %.1f%%, 1st percentile %d)', 100 * zero_min, p01::int) end)
from v;
