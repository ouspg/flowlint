-- Flow-timeout continuations: long connections are cut at the flow timeout and
-- re-emitted as new SYN-less flows on the same 5-tuple, so SYN-less starts
-- come in bursts spaced exactly by the timeout. Flows starting in the same
-- second are ordered longest first, then by a row hash, so that reruns agree.
with c as (
  select src_ip, dst_ip, src_port, dst_port, ts, duration_us,
         lead(ts) over w nts, lead(syn) over w nsyn
  from f where proto = 6 and ts is not null
  window w as (partition by src_ip, dst_ip, src_port, dst_port order by ts, duration_us desc, hash(f))),
cap as (select max(duration_us) / 1e6 cap_s from f)
select 'timeout_splits',
       case when count(*) = 0 then 'n/a'
            when count(*) filter (where duration_us / 1e6 >= 0.98 * cap_s and nsyn = 0
                                  and nts - ts between cap_s - 2 and cap_s + 2) > 0 then 'fire' else 'clean' end,
       count(*) filter (where duration_us / 1e6 >= 0.98 * cap_s and nsyn = 0 and nts - ts between cap_s - 2 and cap_s + 2),
       count(*),
       printf('long connections cut at the %.0f s flow timeout and continued as a new flow without a SYN', any_value(cap_s))
from c, cap;
