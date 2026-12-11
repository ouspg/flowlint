-- IPv6 TCP path never reads the TCP header (all CICFlowMeter lines; the LSPR
-- fork fixed timestamps but not this): IPv6 TCP rows have SYN/FIN/RST counts
-- and both initial windows all zero, while IPv4 TCP rows do not.
with t as (
  select v6, (coalesce(syn, 0) + coalesce(fin, 0) + coalesce(rst, 0) = 0
              and coalesce(fwd_init_win, 0) <= 0 and coalesce(bwd_init_win, 0) <= 0) blank
  from f where proto = 6 and syn is not null)
select 'ipv6_zero_flags',
       case when count(*) filter (where v6) = 0 then 'n/a'
            when avg(blank::int) filter (where v6) > 0.99 and avg(blank::int) filter (where not v6) < 0.5 then 'fire'
            -- v4.2: IPv6 TCP only, no IPv4 rows to show that the flags are read elsewhere
            when avg(blank::int) filter (where v6) > 0.99 and count(*) filter (where not v6) = 0 then 'info'
            else 'clean' end,
       count(*) filter (where v6 and blank), count(*) filter (where v6),
       printf('TCP flags and window sizes all zero (the IPv6 TCP header was never read): IPv6 TCP %.1f%%, IPv4 TCP %s',
              100 * coalesce(avg(blank::int) filter (where v6), 0),
              -- v4.2: 'no rows' rather than 0.0% when there is no IPv4 TCP
              coalesce(printf('%.1f%%', 100 * avg(blank::int) filter (where not v6)), 'no rows'))
from t;
