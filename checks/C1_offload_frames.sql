-- Offload-coalesced frames (TSO/GRO, Liu et al.'s TSO case): packets longer
-- than an Ethernet MTU allows, so packet counts and sizes depend on the
-- capturing host's offload settings.
select 'offload_frames',
       case when count(pkt_len_max) = 0 then 'n/a'
            when count(*) filter (where pkt_len_max > 1514) > 0 then 'fire' else 'clean' end,
       count(*) filter (where pkt_len_max > 1514), count(pkt_len_max),
       printf('packets longer than an Ethernet frame (the capturing host merged segments; packet counts and sizes depend on its offload settings), largest %d bytes', max(pkt_len_max)::bigint)
from f;
