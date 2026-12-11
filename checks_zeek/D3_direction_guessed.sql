-- Direction guesses: Zeek flips a connection whose first packet came from the
-- likely server and marks it with ^. Informational: the share of connections
-- whose direction rests on Zeek's heuristics rather than a SYN.
-- v4.2: n/a without TCP rows or histories; a history Zeek did not write counts as not flipped,
-- so that the count and the share agree; '^' anywhere in the history (a flip after the first packet too)
select 'direction_guessed', case when count(history) = 0 then 'n/a' else 'info' end,
       count(*) filter (where contains(coalesce(history, ''), '^')), count(*),
       printf('%.2f%% of TCP connections flipped by heuristic', 100 * coalesce(avg(contains(coalesce(history, ''), '^')::int), 0))
from z where proto = 'tcp';
