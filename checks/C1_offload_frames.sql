-- Offload-coalesced frames (TSO/GRO, Liu et al.'s TSO case): packets longer
-- than an Ethernet MTU allows, so packet counts and sizes depend on the
-- capturing host's offload settings.
select 'offload_frames',
       -- v4.2: finite values only. DuckDB orders NaN above every number, so a NaN length counted as oversized.
       case when count(pkt_len_max) filter (where isfinite(pkt_len_max)) = 0 then 'n/a'
            when count(*) filter (where isfinite(pkt_len_max) and pkt_len_max > 1514) > 0 then 'fire' else 'clean' end,
       count(*) filter (where isfinite(pkt_len_max) and pkt_len_max > 1514), count(pkt_len_max) filter (where isfinite(pkt_len_max)),
       printf('packets longer than an Ethernet frame (the capturing host merged segments; packet counts and sizes depend on its offload settings), largest %d bytes', max(pkt_len_max) filter (where isfinite(pkt_len_max))::bigint)
from f;
