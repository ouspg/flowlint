-- scope: generic (applies to any flow extractor's output)
-- Inter-arrival time that is a timestamp: NTLFlowLyzer (calculate_IAT in
-- features/utils.py, d99cd53) returns the packet times themselves when a flow has
-- one packet, so every IAT statistic of a one-packet flow is its capture time.
-- A model can then read the time of day, and with it any attack schedule, from an
-- "inter-arrival time" column. Found as a flow IAT within a day of the row's own
-- start time, read as seconds, milliseconds or microseconds; real gaps are at most
-- the flow timeout, far below an epoch time in any of these units.
with t as (
  select ts, coalesce(flow_iat_max, flow_iat_mean) v from f where ts > 1e8),
h as (
  select count(*) n, count(v) n_v,
         count(*) filter (where abs(v - ts) < 86400 or abs(v / 1e3 - ts) < 86400
                                or abs(v / 1e6 - ts) < 86400) hit
  from t)
select 'iat_timestamp',
       case when n_v = 0 then 'n/a' when hit > 0.001 * n_v then 'fire' else 'clean' end,
       hit, n_v,
       case when hit > 0 then printf('%.1f%% of rows give the capture time as their inter-arrival time (one-packet flows in NTLFlowLyzer)', 100.0 * hit / n_v) end
from h;
