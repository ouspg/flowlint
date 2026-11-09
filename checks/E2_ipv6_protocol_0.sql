-- Extension headers not walked: IPv6 packets with a hop-by-hop header (MLD,
-- some ICMPv6) come out as protocol 0. Affects every CICFlowMeter line.
select 'ipv6_protocol_0',
       case when count(proto) = 0 then 'n/a'
            when count(*) filter (where proto = 0 and v6) > 0 then 'fire' else 'clean' end,
       count(*) filter (where proto = 0 and v6), count(*) filter (where v6),
       case when count(*) filter (where proto = 0 and v6) > 0
            then 'IPv6 rows with protocol 0: the extractor did not identify the protocol (see unsupported_traffic for what they are)' end
from f;
