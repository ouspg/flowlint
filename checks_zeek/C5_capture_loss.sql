-- Capture loss as Zeek sees it: TCP connections with missed_bytes > 0
-- (sequence gaps). Not an extractor bug, but it bounds every feature built
-- from byte counts.
select 'capture_loss',
       case when count(missed_bytes) = 0 then 'n/a'
            when avg((missed_bytes > 0)::int) > 0.01 then 'fire' else 'clean' end,
       count(*) filter (where missed_bytes > 0), count(missed_bytes),
       coalesce(printf('%.2f%% of TCP connections have sequence gaps', 100 * avg((missed_bytes > 0)::int)),
                'no missed_bytes values')  -- v4.2: a detail on n/a too
from z where proto = 'tcp';
