-- IPv6 time in milliseconds: stock CICFlowMeter's IPv6 path takes packet times
-- in milliseconds where the IPv4 path uses microseconds, and both are written
-- as microseconds. IPv6 durations and IATs come out 1000 times too small, and
-- raw start times have three digits fewer (a formatted Timestamp shows January
-- 1970). Control: stock with IPv6 on, median duration of multi-packet TCP/UDP
-- flows 21 (IPv6) vs 10,786 (IPv4); fixed path 15,454 vs 10,786. Raw values are
-- compared because the timestamp parser converts each row to seconds.
with t as (
  select v6, try_cast(ts_raw as double) traw, duration_us,
         coalesce(fwd_pkts, 0) + coalesce(bwd_pkts, 0) > 2 and duration_us > 0 multi
  from f where proto in (6, 17) and v6 is not null),
s as (
  select median(duration_us) filter (where v6 and multi) d6, median(duration_us) filter (where not v6 and multi) d4,
         count(*) filter (where v6 and multi) n6, count(*) filter (where not v6 and multi) n4,
         median(log10(traw)) filter (where v6 and traw > 0) l6, median(log10(traw)) filter (where not v6 and traw > 0) l4
  from t)
select 'ipv6_milliseconds',
       case when n6 < 100 or n4 < 100 then 'n/a'
            when d6 / d4 < 0.01 or l4 - l6 between 2.5 and 3.5 then 'fire' else 'clean' end,
       n6, n6 + n4,
       printf('median duration of multi-packet TCP/UDP flows: IPv6 %.0f us, IPv4 %.0f us', d6, d4)
         || coalesce(printf('; raw start times IPv6 ~1e%.0f, IPv4 ~1e%.0f', l6, l4), '')
from s;
