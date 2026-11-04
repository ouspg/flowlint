-- scope: generic (applies to any flow extractor's output)
-- Time inside the features: a column not named as a time whose value is the
-- row's own capture time, read as seconds, milliseconds or microseconds (within a
-- day of the row's start). A model can then read the time of day, and with it any
-- attack schedule, from a feature. Found without knowing why: NTLFlowLyzer's
-- one-packet flows carry their timestamp as every inter-arrival statistic
-- (26_iat_timestamp), and a join or export step can do the same. Columns whose
-- names say they are times, and the flow ID, are left out. On a sample of
-- 200,000 rows; a column counts when more than 0.1% of them hit.
with s as (
  select * from rawts where __ts > 1e8 using sample 200000 rows (reservoir, 7)),
u as (
  unpivot (select columns(* exclude (__ts))::varchar, __ts as __t from s)
  on columns(* exclude (__t)) into name col value val),
v as (
  select col, try_cast(val as double) x, __t from u
  where not regexp_matches(lower(col), 'time|stamp|date|seen|start|end|^ts$|flow.?id|^uid$')),
h as (
  select col, count(x) n,
         count(*) filter (where abs(x - __t) < 86400 or abs(x / 1e3 - __t) < 86400
                                or abs(x / 1e6 - __t) < 86400) hit
  from v group by col),
t as (select (select count(*) from s) n, list(col order by hit desc, col) filter (where hit > 0.001 * n) cols,
             max(hit) filter (where hit > 0.001 * n) top from h)
select 'time_in_features',
       case when n = 0 then 'n/a' when len(coalesce(cols, [])) > 0 then 'fire' else 'clean' end,
       coalesce(top, 0), n,
       case when len(coalesce(cols, [])) > 0
            then printf('%d columns hold the row''s own capture time in up to %.1f%% of sampled rows: %s',
                        len(cols), 100.0 * top / n, array_to_string(cols[1:8], ', ')
                        || case when len(cols) > 8 then ', ...' else '' end) end
from t;
