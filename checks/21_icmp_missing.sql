-- No ICMP: stock CICFlowMeter (V3, the CIC-IDS2017 build, and V4 master) maps
-- nothing but TCP and UDP to a protocol number, so ICMP, OSPF, GRE and the rest
-- end up as protocol 0 (CIC-IDS2017 as released, CSE-CIC-IDS2018, and also
-- Engelen et al.'s corrected CIC-IDS2017; later lines such as Huang et al.'s
-- have ICMP). Protocol-0 rows with not a single
-- protocol-1 row mean ICMP was not told apart; any real network has ICMP.
select 'icmp_missing',
       case when count(proto) = 0 then 'n/a'
            when count(*) filter (where proto = 1) = 0 and count(*) filter (where proto = 0) >= 10 then 'fire'
            else 'clean' end,
       count(*) filter (where proto = 0), count(proto),
       printf('%d rows with protocol 1 (ICMP), %d with protocol 0, %d with protocol 58 (ICMPv6)',
              count(*) filter (where proto = 1), count(*) filter (where proto = 0),
              count(*) filter (where proto = 58))
from f;
