-- Direction guesses: Zeek flips a connection whose first packet came from the
-- likely server and marks it with ^. Informational: the share of connections
-- whose direction rests on Zeek's heuristics rather than a SYN.
select 'direction_guessed', 'info', count(*) filter (where starts_with(history, '^')), count(*),
       printf('%.2f%% of TCP connections flipped by heuristic', 100 * avg(starts_with(history, '^')::int))
from z where proto = 'tcp';
