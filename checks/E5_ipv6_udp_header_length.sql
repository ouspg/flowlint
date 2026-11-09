-- IPv6 UDP header length read from the TCP header: stock CICFlowMeter's IPv6
-- path sets a UDP packet's header bytes from the (stale) TCP header object, so
-- Fwd Header Length per packet is not the 8 bytes of a UDP header. Compared
-- with IPv4 UDP rather than with 8, since lineages count header bytes
-- differently. Control: stock with IPv6 on, 31.3 bytes per packet on IPv6 UDP
-- vs 8.0 on IPv4; fixed path 8.0 on both.
with t as (
  select v6, fwd_hdr_len / fwd_pkts h from f
  where proto = 17 and v6 is not null and fwd_pkts > 0 and fwd_hdr_len is not null),
s as (select median(h) filter (where v6) h6, median(h) filter (where not v6) h4,
             count(*) filter (where v6) n6, count(*) filter (where not v6) n4,
             count(*) filter (where v6 and h <> (select median(h) from t where not v6)) off6 from t)
select 'ipv6_udp_header_length',
       case when n6 < 100 or n4 < 100 then 'n/a'
            when abs(h6 - h4) >= 4 or off6 > 0.5 * n6 then 'fire' else 'clean' end,
       off6, n6,
       printf('UDP header bytes per forward packet (median): IPv6 %.1f, IPv4 %.1f; %d IPv6 UDP rows differ from the IPv4 value',
              h6, h4, off6)
from s;
