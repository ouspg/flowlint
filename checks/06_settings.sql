-- Settings inferred from the output: flow timeout = the duration cap
-- (CICFlowMeter default 120 s), timestamp resolution from the raw values.
select 'inferred_flow_timeout', 'info', null, count(duration_us),
       printf('max duration %.1f s; 99.99th pct %.1f s',
              max(duration_us) / 1e6, quantile_cont(duration_us, 0.9999) / 1e6)
from f where duration_us is not null
union all
select 'timestamp_resolution', 'info', null, count(ts),
       case when count(ts) = 0 then 'no parseable timestamps'
            when avg((ts = floor(ts / 60) * 60)::int) > 0.5
              then printf('whole minutes on %.0f%% of rows (boundary checks impossible)', 100 * avg((ts = floor(ts / 60) * 60)::int))
            when avg((ts = floor(ts))::int) > 0.99 then 'seconds'
            else 'sub-second' end
from f;
