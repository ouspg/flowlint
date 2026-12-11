-- Flow-timeout continuations: long connections are cut at the flow timeout and
-- re-emitted as new SYN-less flows on the same 5-tuple, so SYN-less starts
-- come in bursts spaced exactly by the timeout. Flows starting in the same
-- second are ordered longest first, then by a row hash, so that reruns agree.
-- The 5-tuple is taken without direction: a continuation can start with a
-- packet from the server (CICFlowMeter V3 on the synthetic pcap). Durations
-- that are not microseconds (a cap under 10 s: the Python port's seconds) n/a,
-- and so is output without address columns (v1 grouped by whatever columns
-- existed, i.e. the destination port alone on CSE-CIC-IDS2018's processed files,
-- and fired spuriously there).
with c as (
  select ts, duration_us, lead(ts) over w nts, lead(syn) over w nsyn
  from f where proto = 6 and ts is not null
  window w as (partition by least(src_ip || '#' || src_port, dst_ip || '#' || dst_port),
                            greatest(src_ip || '#' || src_port, dst_ip || '#' || dst_port)
               order by ts, duration_us desc, hash(f))),
-- The flow timeout bounds every flow's duration, so the longest duration estimates it: when
-- flows were cut at the timeout, the longest lies within a packet gap of it; when none reached
-- it, the estimate is low but there are no cuts to find. A duration past the true timeout (a
-- wrong value) raises the estimate and silences the check, a false clean rather than a false
-- fire. v4.2: non-finite durations are no duration (one NaN set the cap). A rule tried
-- during v4.2 took the cap from durations that recur. It was dropped before release: its
-- 2 s neighbor test found a timeout of 1685 s in BCCC's sparse tail and fired there.
cap as (select max(duration_us) filter (where isfinite(duration_us)) / 1e6 cap_s,
              -- SYN counter broken (as E6 tcp_flag_counts): CICFlowMeter V3 counts 1 on
              -- SYN-less continuations and 0 on the opening flow, so the SYN test is dropped.
              -- v4.2: no SYN column counts as broken (timing alone), as in l2flags; NULL made every row clean.
              (count(syn) filter (where proto = 6) = 0 or avg((syn = 0)::int) filter (where proto = 6) > 0.5) flags_broken from f),
k as (select c.*, isfinite(duration_us) and duration_us / 1e6 >= 0.98 * cap_s and (nsyn = 0 or flags_broken)
                  and nts - ts between cap_s - 2 and cap_s + 2 cut from c, cap)
select 'timeout_splits',
       case when count(*) = 0 or any_value(cap_s) is null or any_value(cap_s) < 10 or (select count(src_ip) from f) = 0 then 'n/a'
            when count(*) filter (where cut) > 0 then 'fire' else 'clean' end,
       count(*) filter (where cut), count(*),
       printf('long connections cut at the %.0f s flow timeout and continued as a new flow without a SYN', any_value(cap_s))
         || case when any_value(flags_broken) then ' (SYN counter broken: continuation found by timing alone)' else '' end
from k, cap;
