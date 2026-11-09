-- Per-file processing: connections already open when a file starts have no
-- SYN in either direction. Zeek keeps direction right most of the time (port
-- heuristics, marked ^), but each such connection is still split into two
-- records. Spikes of SYN-less TCP starts are the file starts; the share of
-- spikes in the first seconds of an hour tells hourly rotation.
with m as (
  select floor(ts) s, count(*) n from z
  where proto = 'tcp' and not contains(coalesce(history, ''), 'S') and not contains(coalesce(history, ''), 's')
  group by 1),
st as (select median(n) med from m),
sp as (select s, n from m, st where n >= greatest(20, 20 * med))
select 'file_boundaries',
       case when (select count(*) from m) = 0 then 'n/a' when count(*) > 0 then 'fire' else 'clean' end,
       count(*), (select count(*) from m),
       printf('%d spike seconds (>=20x median %.0f), %d of them within 5 s of a full hour; first: %s',
              count(*), any_value((select med from st)), count(*) filter (where s % 3600 < 5),
              coalesce(string_agg(strftime(to_timestamp(s), '%m-%d %H:%M:%SZ'), ', ' order by s)[1:120], 'none'))
from sp;
