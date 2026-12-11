-- IPv6 time in milliseconds: stock CICFlowMeter's IPv6 path takes packet times
-- in milliseconds where the IPv4 path uses microseconds, and both are written
-- as microseconds. IPv6 start times come out 1000 times too small: three digits
-- fewer as raw epoch numbers, or dates in January 1970 once formatted. Durations
-- and IATs are 1000 times too short as well, but that is reported only, not
-- tested: how long IPv6 and IPv4 flows last depends on the traffic (a synthetic
-- mix of IPv6 handshakes and long IPv4 connections looked like the bug). Raw
-- values are compared because the timestamp parser converts each row.
-- Control: stock with IPv6 on, raw start times ~1e12 (IPv6) vs ~1e15 (IPv4).
with t as (
  select v6, try_cast(ts_raw as double) traw, ts, duration_us,
         coalesce(fwd_pkts, 0) + coalesce(bwd_pkts, 0) > 2 and duration_us > 0 multi
  from f where proto in (6, 17) and v6 is not null),
s as (
  select count(*) filter (where v6) n6, count(*) filter (where not v6) n4,
         median(log10(traw)) filter (where v6 and traw > 0) l6, median(log10(traw)) filter (where not v6 and traw > 0) l4,
         median(ts) filter (where v6 and ts > 0) t6, median(ts) filter (where not v6 and ts > 0) t4,
         median(duration_us) filter (where v6 and multi) d6, median(duration_us) filter (where not v6 and multi) d4
  from t),
v as (
  -- v4.2: no start times for one family (no timestamp column) is n/a, not clean
  select *, n6 < 100 or n4 < 100 or (l6 is null and t6 is null) or (l4 is null and t4 is null) na from s)
select 'ipv6_milliseconds',
       case when na then 'n/a'
            when l4 - l6 between 2.5 and 3.5 or t6 / t4 between 1e-4 and 1e-2 then 'fire' else 'clean' end,
       case when na then 0 else n6 end, n6 + n4,
       coalesce(printf('raw start times IPv6 ~1e%.0f, IPv4 ~1e%.0f; ', l6, l4), '')
         -- v4.2: each part on its own, so that one missing value (no multi-packet IPv6 flow) does not blank the detail
         || coalesce(printf('median start IPv6 %s, IPv4 %s; ', strftime(to_timestamp(t6), '%Y-%m-%d'), strftime(to_timestamp(t4), '%Y-%m-%d')), '')
         || coalesce(printf('median duration of multi-packet TCP/UDP flows IPv6 %.0f us, IPv4 %.0f us', d6, d4), '')
from v;
