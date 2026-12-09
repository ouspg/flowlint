-- Packets out of time order in the input: CICFlowMeter takes the last packet's
-- timestamp as given, so a capture that is not time-ordered yields flows whose
-- duration is negative (and rates computed from it). Huang et al. run reordercap
-- first; CICFlowMeter itself only prints a one-time warning. A few microseconds
-- (CIC-IDS2017: 115 rows, -1 to -13 us) is timestamp jitter and only info; a
-- millisecond or more (LSPR24: 1.95M rows, to -39.7 ms) means the input was not
-- sorted. Flows more than 400 days from the median start have corrupt
-- timestamps (C3 timestamps_out_of_range) and are left out here.
with m as (select median(ts) med from f where ts is not null),
g as (select f.* from f, m where f.ts is null or m.med is null or m.med < 631152000
                              or abs(f.ts - m.med) <= 400 * 86400)
select 'disordered_input',
       case when count(duration_us) = 0 then 'n/a'
            when count(*) filter (where duration_us <= -1000) > 0 then 'fire'
            when count(*) filter (where duration_us < 0) > 0 then 'info' else 'clean' end,
       count(*) filter (where duration_us < 0), count(duration_us),
       printf('%d flows with negative duration (%d of 1 ms or more), most negative %.3f ms',
              count(*) filter (where duration_us < 0), count(*) filter (where duration_us <= -1000),
              coalesce(min(duration_us), 0) / 1e3)
from g;
