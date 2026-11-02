-- scope: generic (applies to any flow extractor's output)
-- Corrupt capture timestamps: a packet whose capture time is garbage (a broken
-- pcap record, bytes read as a timestamp) gives a flow far outside the
-- dataset's time span, and flows mixing it with good packets get durations of
-- days, positive or negative. CSE-CIC-IDS2018: 14 protocol-0 flows dated
-- January 1970 inside February 2018 files, durations down to -10.6 days.
-- Out of range = more than 400 days from the median start time. Datasets with
-- relative timestamps (time since capture start) are n/a: 18_timestamp_format.
with m as (select median(ts) med from f where ts is not null),
o as (select f.*, abs(ts - med) > 400 * 86400 bad from f, m where ts is not null)
select 'timestamps_out_of_range',
       case when count(*) = 0 or (select med from m) < 631152000 then 'n/a'
            when count(*) filter (where bad) > 0 then 'fire' else 'clean' end,
       count(*) filter (where bad), count(*),
       printf('%d flows start more than 400 days from the median (%s)', count(*) filter (where bad),
              strftime(to_timestamp((select med from m)), '%Y-%m-%d'))
         || coalesce(': ' || strftime(to_timestamp(min(ts) filter (where bad)), '%Y-%m-%d') || ' to '
                     || strftime(to_timestamp(max(ts) filter (where bad)), '%Y-%m-%d')
                     || '; protocols ' || (select string_agg(p || ' ' || n, ', ' order by n desc)
                                           from (select coalesce(proto::varchar, '?') p, count(*) n
                                                 from o where bad group by 1))
                     || '; durations ' || printf('%.1f to %.1f days', min(duration_us) filter (where bad) / 864e8,
                                                  max(duration_us) filter (where bad) / 864e8), '')
from o;
