-- IPv4 frames read as IPv6: with IPv6 enabled, an IPv4 packet whose protocol is
-- missing from jnetpcap's enum (OSPF) falls through to the IPv6 decoder, which
-- reads a header at frame offset 0. The "source address" then holds MAC bytes,
-- ethertype 0800 and the IPv4 version/IHL byte 45, and the last byte is the IPv4
-- protocol: one protocol-0 flow per packet.
with g as (
  -- v4.2: also hextets without leading zeros (800), as Java's Inet6Address writes them
  select src_ip, v6, v6 and split_part(upper(src_ip), ':', 3) in ('0800', '800')
                   and split_part(upper(src_ip), ':', 4) like '45%' bogus
  from f)
select 'ipv4_frames_as_ipv6',
       case when count(src_ip) = 0 then 'n/a'
            when count(*) filter (where bogus) > 0 then 'fire' else 'clean' end,
       count(*) filter (where bogus), count(*) filter (where v6),
       (select 'ip proto ' || string_agg(p || ': ' || n, ', ' order by n desc) from (
          -- v4.2: the last byte of the last hextet, padded; try_cast, so an odd address cannot fail the check
          select try_cast('0x' || right(lpad(split_part(src_ip, ':', -1), 2, '0'), 2) as int) p, count(*) n
          from g where bogus group by 1))
from g;
