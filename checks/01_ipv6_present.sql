-- scope: generic (applies to any flow extractor's output)
-- IPv6 dropped: stock CICFlowMeter ships with readIP6=false and the Python port
-- filters on "ip"; a dataset with no IPv6 rows at all may have lost them.
-- A warning, not proof: the traffic may really be IPv4-only.
select 'ipv6_present',
       case when count(src_ip) = 0 then 'n/a'
            when count(*) filter (where v6) = 0 then 'fire' else 'clean' end,
       count(*) filter (where v6), count(src_ip),
       case when count(*) filter (where v6) = 0 then 'no IPv6 rows at all: the extractor may have dropped them (stock CICFlowMeter reads IPv4 only unless readIP6 is set)' else null end
from f;
