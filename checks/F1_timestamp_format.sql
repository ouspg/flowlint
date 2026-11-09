-- How the Timestamp column is written, a lineage hint:
-- * dd/MM/yyyy hh:mm:ss AM/PM: Java CICFlowMeter (all lines);
-- * dd/MM/yyyy hh:mm:ss without AM/PM, no hour above 12: CICFlowMeter V3 (its format
--   string uses the 12-hour `hh` and no `a`; 13:30Z is written as 01:30), so
--   afternoon looks like morning;
-- * d/M/yyyy H:mm without seconds or AM/PM: CIC-IDS2017 as released (V3's clock, then
--   seconds and leading zeros lost in a later re-save);
-- * MM/dd/yyyy HH:mm:ss, 24 h: NetFlowMeter with --absolute-time;
-- * small integers from 0: time since the capture started (NetFlowMeter default),
--   so the date is lost;
-- * epoch seconds or microseconds: our patched build (-Dcic.epochMicros), the
--   LSPR fork, or a post-processing step;
-- * yyyy-MM-dd HH:mm:ss without a zone: the Python cicflowmeter port, in the local
--   time of the machine that ran it (16:30 for 13:30Z when run at UTC+3), so the
--   UTC position of every flow depends on where it was extracted.
-- Dates without seconds on a 24-hour clock: a spreadsheet's re-save (InSDN
-- 12/1/2020 1:14, CRCDDoS2022 6/3/2021 11:10); no extractor writes them.
-- When the file shows a re-save (a saved pandas index, integers as floats), the
-- format may be the re-saving tool's: CIC-DDoS2019's zone-less microsecond
-- timestamps are pandas', over CICFlowMeter V3 output.
with t as (select ts_raw r from f where ts_raw is not null and ts_raw <> ''),
p as (select r,
        try_cast(nullif(regexp_extract(r, '^(\d{1,2})/(\d{1,2})/\d{4}', 1), '') as int) a,
        try_cast(nullif(regexp_extract(r, '^(\d{1,2})/(\d{1,2})/\d{4}', 2), '') as int) b,
        try_cast(nullif(regexp_extract(r, ' (\d{1,2}):', 1), '') as int) h,
        regexp_matches(r, '(?i)[ap]m$') ampm,
        regexp_matches(r, ' \d{1,2}:\d{2}:\d{2}') secs,
        try_cast(r as double) num
      from t where regexp_matches(r, '^\d{1,2}/\d{1,2}/\d{4}') or try_cast(r as double) is not null),
iso as (select count(*) n, count(*) filter (where regexp_matches(r, '[+-]\d{2}:?\d{2}$|Z$')) zoned
        from t where regexp_matches(r, '^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}')),
s as (select count(*) n,
        count(*) filter (where num is not null) nums, min(num) minnum, max(num) maxnum,
        count(*) filter (where a > 12) a13, count(*) filter (where b > 12) b13,
        count(*) filter (where h > 12) h13, count(*) filter (where ampm) ap,
        count(*) filter (where num is null and not secs) nosecs
      from p)
select 'timestamp_format',
       case when (select n from iso) > 0.5 * (select count(*) from t) and (select zoned from iso) = 0 then 'fire'
            when n = 0 and (select n from iso) = 0 then 'n/a'
            when nums = n and maxnum < 1e9 then 'fire'
            when nums < n and ap <= 0.5 * n and h13 = 0 then 'fire'
            else 'info' end,
       null, n,
       case when (select n from iso) > 0.5 * (select count(*) from t)
              then case when (select zoned from iso) = 0
                        then 'yyyy-MM-dd HH:mm:ss without a time zone (local time of the extracting machine: Python cicflowmeter port, or the unpatched Engelen/Huang command-line tool)'
                        else 'ISO dates with a time zone' end
            when n = 0 then 'no parseable Timestamp values'
            when nums = n and maxnum < 1e9 then printf('numbers from %.0f to %.0f: time since the capture started, not dates (NetFlowMeter default?); the date is lost', minnum, maxnum)
            when nums = n then 'epoch numbers (patched build, LSPR fork, or post-processing)'
            when ap > 0.5 * n and a13 > 0 then 'dd/MM/yyyy hh:mm:ss AM/PM (Java CICFlowMeter)'
            when ap > 0.5 * n then 'd/M/yyyy with AM/PM (Java CICFlowMeter; day/month order not provable from these dates)'
            when nosecs > 0.5 * n and h13 = 0 then 'd/M/yyyy H:mm, no seconds, no AM/PM, no hour above 12: 12-hour clock with AM/PM dropped (CIC-IDS2017 as released)'
            when nosecs <= 0.5 * n and h13 = 0
              then 'dd/MM/yyyy hh:mm:ss, no AM/PM, no hour above 12: 12-hour clock without AM/PM (CICFlowMeter V3), or data from mornings only'
            when nosecs > 0.5 * n and b13 > 0
              then 'M/d/yyyy H:mm, no seconds, 24 h: re-saved by a spreadsheet (US date order), seconds lost'
            when nosecs > 0.5 * n
              then 'd/M/yyyy H:mm or M/d/yyyy H:mm, no seconds, 24 h: re-saved by a spreadsheet, seconds lost'
            when b13 > 0 and h13 > 0 then 'MM/dd/yyyy HH:mm:ss, 24 h (NetFlowMeter --absolute-time)'
            when a13 > 0 and h13 > 0 then 'dd/MM/yyyy HH:mm:ss, 24 h'
            else 'date strings, order and clock unclear' end
       || case when index_column() is not null
                    or exists (select 1 from numfmt where kind = 'int' and n > 0 and dotzero > 0.5 * n)
               then '; the file was re-saved (post_processing_tools), so this may be the re-saving tool''s format, not the extractor''s'
               else '' end
from s;
