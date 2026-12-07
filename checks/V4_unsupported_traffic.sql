-- Traffic the extractor did not understand. CICFlowMeter maps only TCP, UDP,
-- ICMP, IGMP, SCTP (and ICMPv6 in fixed lines); anything else is protocol 0 in the
-- stock lineage, or its real number in forks that fixed protocol numbers. The
-- rows understate it: a tunnel is one row per timeout but every packet inside
-- it is invisible, so the check counts packets. Classes, by signature:
--   tunnel        protocol 4/41/47, or protocol 0 between two unicast addresses
--                 with 1,000+ packets (GRE/IP-in-IP whose inner flows were not decoded)
--   fragment      protocol 0 starting within 10 ms of a TCP/UDP row on the same
--                 address pair (CICFlowMeter makes non-first fragments their own flow)
--   routing       OSPF/VRRP/PIM multicast (224.0.0.5/6/13/18, ff02::5/6/d), or protocol 89/112/103
--   mld           IPv6 multicast to ff02::1/::16 with protocol 0 (ICMPv6 behind hop-by-hop)
--   garbage       IPv4 frames read as IPv6 (see E3 ipv4_frames_as_ipv6), or ARP read as IPv4:
--                 8.6.0.1 -> 8.0.6.4 is the ARP header (ethertype 0806, htype 1,
--                 ptype 0800, lengths 6/4) taken as addresses (CIC-IDS2017); v4.1 also
--                 8.0.69.0 at either end, the IPv4 ethertype and header start (08 00 45 00)
--                 read at a wrong offset (68 rows in CIC-IDS2017 as released, port-5060 TCP)
--   other         anything else not TCP/UDP/ICMP/ICMPv6/IGMP/SCTP
with o as (
  select *, coalesce(fwd_pkts, 0) + coalesce(bwd_pkts, 0) pkts,
         upper(dst_ip) d,
         (v6 and split_part(upper(src_ip), ':', 3) = '0800' and split_part(upper(src_ip), ':', 4) like '45%')
           or (src_ip, dst_ip) in (('8.6.0.1', '8.0.6.4'), ('8.0.6.4', '8.6.0.1'))
           or '8.0.69.0' in (src_ip, dst_ip) garbage
  from f where proto is not null and proto not in (1, 2, 6, 17, 58, 132)),
l4 as (select src_ip, dst_ip, ts from f where proto in (6, 17)),
c as (
  select o.*,
    case
      when garbage then 'garbage'
      when proto in (4, 41, 47) then 'tunnel'
      when proto in (89, 103, 112)
        or d in ('224.0.0.5', '224.0.0.6', '224.0.0.13', '224.0.0.18')
        or regexp_matches(d, '^FF02(:0000)*:000[56D]$|^FF02::[56D]$') then 'routing'
      when proto = 0 and v6 and regexp_matches(d, '^FF02(:0000)*:00(01|16)$|^FF02::(1|16)$') then 'mld'
      when proto = 0 and exists (select 1 from l4 where l4.src_ip = o.src_ip and l4.dst_ip = o.dst_ip
                                   and abs(l4.ts - o.ts) < 0.01) then 'fragment'
      when proto = 0 and not (d like '224.%' or d like 'FF%' or d like '255.%')
        and sum(pkts) over (partition by least(src_ip, dst_ip), greatest(src_ip, dst_ip)) >= 1000 then 'tunnel'
      else 'other' end cls
  from o)
select 'unsupported_traffic',
       case when count(proto) filter (where true) = 0 and (select count(proto) from f) = 0 then 'n/a'
            when count(*) filter (where cls in ('tunnel', 'fragment', 'garbage', 'other')) > 0 then 'fire'
            when count(*) > 0 then 'info' else 'clean' end,
       count(*), (select count(*) from f),
       (select string_agg(cls || ' ' || n || ' rows/' || p::bigint || ' pkts ('
                          || round(100.0 * p / nullif(t, 0), 2) || '% of packets)', ', ' order by p desc)
          from (select cls, count(*) n, sum(pkts) p from c group by cls),
               (select sum(coalesce(fwd_pkts, 0) + coalesce(bwd_pkts, 0)) t from f))
from c;
