-- Broken TCP flag counters: in CIC-IDS2017 as released, SYN Flag Count is 0 on
-- 93% of TCP rows (6% after Engelen et al.'s regeneration). A real capture has a
-- SYN in most TCP flows that start inside it, so a SYN-less majority means the
-- counter (or the flow construction) is broken. IPv6 rows are left to
-- 02_ipv6_zero_flags; without address columns (CSE-CIC-IDS2018's processed
-- files) the family is unknown and all TCP rows count.
select 'tcp_flag_counts',
       case when count(syn) = 0 then 'n/a'
            when avg((syn = 0)::int) > 0.5 then 'fire' else 'clean' end,
       count(*) filter (where syn = 0), count(syn),
       'SYN Flag Count 0 on ' || round(100.0 * avg((syn = 0)::int), 1) || '% of '
         || case when count(v6) = 0 then 'TCP rows (no address columns: IPv6 rows not told apart)'
                 when count(v6) < count(*) then 'TCP rows (address columns on some: IPv6 told apart only there)'
                 else 'IPv4 TCP rows' end
from f where proto = 6 and not coalesce(v6, false);
