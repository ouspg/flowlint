-- scope: generic (applies to any flow extractor's output)
-- UDP dropped: NTLFlowLyzer writes IPv4 TCP flows only. Real traffic always has
-- UDP (DNS at least), so a dataset without any UDP rows lost it in extraction or
-- was filtered afterwards. A warning, not proof: a capture may be TCP-only.
select 'udp_present',
       case when count(proto) = 0 then 'n/a'
            when count(*) filter (where proto = 17) = 0 then 'fire' else 'clean' end,
       count(*) filter (where proto = 17), count(proto),
       case when count(*) filter (where proto = 17) = 0
            then printf('no UDP rows among %d: the extractor may read TCP only (NTLFlowLyzer does), or UDP was filtered out', count(proto)) end
from f;
