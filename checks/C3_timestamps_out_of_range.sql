-- scope: generic (applies to any flow extractor's output)
-- Corrupt capture timestamps: a packet whose capture time is garbage (a broken
-- pcap record, bytes read as a timestamp) gives a flow far outside the
-- dataset's time span, and flows mixing it with good packets get durations of
-- days, positive or negative. CSE-CIC-IDS2018: 14 protocol-0 flows dated
-- January 1970 inside February 2018 files, durations down to -10.6 days.
-- Out of range = more than 400 days from the median start time. Datasets with
-- relative timestamps (time since capture start) are n/a: F1 timestamp_format.
with m as (select median(ts) med from f where ts is not null),
o as (select f.*, abs(ts - med) > 400 * 86400 bad from f, m where ts is not null)
select 'timestamps_out_of_range',
       case when count(*) = 0 or (select med from m) < 631152000 then 'n/a'
            when count(*) filter (where bad) > 0 then 'fire' else 'clean' end,
       count(*) filter (where bad), count(*),
       printf('%d flows start more than 400 days from the median (%s)', count(*) filter (where bad),
              strftime(to_timestamp((select med from m)), '%Y-%m-%d'))
         -- v4.2: a time past what to_timestamp takes (a garbage 1e20; its ceiling is about 9.2e12 s) is printed
         -- as a number, not an error; 2.5e11 s keeps the year four digits
         || coalesce(': ' || case when abs(min(ts) filter (where bad)) < 2.5e11 then strftime(to_timestamp(min(ts) filter (where bad)), '%Y-%m-%d') else printf('%g s', min(ts) filter (where bad)) end || ' to '
                     || case when abs(max(ts) filter (where bad)) < 2.5e11 then strftime(to_timestamp(max(ts) filter (where bad)), '%Y-%m-%d') else printf('%g s', max(ts) filter (where bad)) end
                     || '; protocols ' || (select string_agg(p || ' ' || n, ', ' order by n desc)
                                           from (select coalesce(proto::varchar, '?') p, count(*) n
                                                 from o where bad group by 1))
                     -- v4.2: without a duration column only this clause is left out
                     || coalesce('; durations ' || printf('%.1f to %.1f days', min(duration_us) filter (where bad) / 864e8,
                                                  max(duration_us) filter (where bad) / 864e8), ''), '')
from o;
