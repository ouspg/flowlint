-- scope: generic (applies to any flow extractor's output)
-- Per-file extraction with a first-packet tool: at each capture-file boundary,
-- connections already open come out without a SYN and reversed (well-known
-- source port, ephemeral destination port). Seconds where such rows spike far
-- above the typical second are candidates. A spike alone is info (a burst of
-- traffic looks the same); it is a finding when spikes sit on a grid, as file
-- rotation does: at least two within 5 s after a full or half hour, or at least
-- three equally spaced (gaps equal to within 5 s, a minute or more apart; bursts
-- that regular are rare, and worth a look if they occur). With timestamps
-- in whole minutes every row lands on :00 and the check cannot work (n/a).
with base as (
  select ts from f
  where proto = 6 and syn = 0 and src_port < 1024 and dst_port >= 32768 and ts is not null),
res as (select avg((ts = floor(ts / 60) * 60)::int) minute_share from f where ts is not null),
r as (select floor(ts) s, count(*) n from base group by 1),
st as (select median(n) med, count(*) secs from r),
sp0 as (select s, n from r, st where n >= greatest(20, 20 * med)),
-- Spike seconds less than 5 s apart are one event (a boundary spills into the next second).
ev as (select s, n, sum(new_ev) over (order by s) e
       from (select s, n, coalesce(s - lag(s) over (order by s) > 5, true)::int new_ev from sp0)),
-- v4.2: modulo kept non-negative, so that a pre-1970 (garbage) time is not 'aligned'
sp as (select min(s) s, sum(n) n, ((min(s) % 1800) + 1800) % 1800 < 6 aligned from ev group by e),
g as (select round((s - lag(s) over (order by s)) / 5) * 5 gap_s from sp),
grid as (select gap_s, count(*) k from g where gap_s >= 60 group by 1 order by k desc, gap_s limit 1),
agg as (
  select count(*) spikes, count(*) filter (where aligned) aligned_n,
         string_agg(case when aligned then strftime(to_timestamp(s), '%Y-%m-%d %H:%M:%SZ') end, ', ' order by s) aligned_list,
         string_agg(case when not aligned then strftime(to_timestamp(s), '%Y-%m-%d %H:%M:%SZ') end, ', ' order by n desc, s) other_list
  from sp)
select 'file_boundaries',
       -- v4.2: n/a when the columns are missing; no reversed SYN-less rows at all is clean
       case when (select count(*) from f where proto = 6 and syn is not null and src_port is not null
                                          and dst_port is not null and ts is not null) = 0 then 'n/a'
            when (select minute_share from res) > 0.5 then 'n/a'
            when aligned_n >= 2 or coalesce((select k from grid), 0) >= 2 then 'fire'
            when spikes > 0 then 'info' else 'clean' end,
       spikes, (select secs from st),
       case when (select count(*) from f where proto = 6 and syn is not null and src_port is not null
                                          and dst_port is not null and ts is not null) = 0
                 then 'no TCP rows with SYN counts, ports and timestamps'  -- v4.2
            when (select minute_share from res) > 0.5 then 'timestamps are whole minutes: boundaries cannot be seen'
            else printf('%d spike events (seconds >=20x median %.0f): at full/half hour: %s; grid: %s; others (traffic bursts?): %s',
                        spikes, coalesce((select med from st), 0), coalesce(aligned_list, 'none'),
                        coalesce((select printf('every %d s, %d events', gap_s::int, k + 1) from grid where k >= 2), 'none'),
                        coalesce(left(other_list, 400), 'none')) end
from agg;
