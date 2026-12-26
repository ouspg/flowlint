-- The idle timeout, bounded from the output (after v4.2). An extractor that ends a flow
-- after a silence of T seconds leaves two traces: no row holds a packet gap above T, so
-- the largest IAT max of any row is a lower bound; and a connection that falls silent
-- and resumes becomes two rows, so the smallest gap between consecutive rows on one
-- 5-tuple, with the earlier row not closed (fewer than two FINs, no RST) and not cut at
-- the flow timeout (F3: its duration plus the gap under the longest duration), above the
-- lower bound, is an upper bound. CICFlowMeter has no
-- idle timeout (its activity timeout only splits the active/idle statistics), so there
-- only a lower bound is expected. Info only: the window is a setting, not a fault. An
-- empty window (a row with a gap longer than a split elsewhere) says the rows were not
-- all made with one setting, or another rule split them.
-- IAT unit: from two-packet rows, whose one gap is their duration (us, ms or s). Rows
-- whose IAT max exceeds their duration are left out (E11: NTLFlowLyzer gives one-packet
-- rows the capture time as IAT).
with u as (
  select case when median(pkt_iat_max / duration_us) between 0.5 and 2 then 1e6
              when median(pkt_iat_max / duration_us) between 5e-4 and 2e-3 then 1e3
              when median(pkt_iat_max / duration_us) between 5e-7 and 2e-6 then 1 end unit_div
  from f where fwd_pkts + bwd_pkts = 2 and duration_us > 1000 and pkt_iat_max > 0),
lo as (
  select max(pkt_iat_max / unit_div) filter (where pkt_iat_max / unit_div <= duration_us / 1e6 * (1 + 1e-6) + 1e-6) lo_s,
         count(*) filter (where pkt_iat_max is not null) n_iat
  from f, u where fwd_pkts + bwd_pkts >= 2 and isfinite(duration_us)),
cap as (select max(duration_us) filter (where isfinite(duration_us)) / 1e6 cap_s,
              -- gaps between rows need sub-second start times (CIC-IDS2017's are not)
              avg((ts <> floor(ts))::int) > 0.5 subsec from f),
g as (
  select ts - lag(ts + duration_us / 1e6) over w gap,
         lag(fin) over w pfin, lag(rst) over w prst, lag(duration_us) over w pdur, proto
  from f where ts is not null and src_ip is not null and isfinite(duration_us)
  window w as (partition by proto, least(src_ip || '#' || src_port, dst_ip || '#' || dst_port),
                            greatest(src_ip || '#' || src_port, dst_ip || '#' || dst_port)
               order by ts, duration_us)),
hi as (
  select min(gap) filter (where gap > lo_s) hi_s,
         -- splits of unclosed connections after a silence shorter than a gap kept inside a
         -- row elsewhere, but more than half as long: the same rule cannot have made both
         count(*) filter (where gap > lo_s / 2 and gap <= lo_s) n_conf,
         min(gap) filter (where gap > lo_s / 2 and gap <= lo_s) conf_s
  from g, lo, cap
  -- not cut at the flow timeout: an extractor that tests the duration when the next packet
  -- arrives cuts a row whose next packet would end past the cap, after any silence
  where gap is not null and pdur / 1e6 + gap < 0.98 * cap_s
    and (proto <> 6 or (coalesce(pfin, 0) < 2 and coalesce(prst, 0) = 0)))
select 'inferred_idle_timeout',
       case when lo_s is null then 'n/a' else 'info' end,
       null, n_iat,
       case when (select unit_div from u) is null then 'IAT unit not found (no two-packet rows with an IAT equal to their duration)'
            when lo_s is null then 'no IAT max column'
            else printf('largest packet gap inside a row %.3f s', lo_s)
                 || case when lo_s >= 0.95 * cap_s then printf(' (near the %.0f s flow timeout: no idle timeout shorter than that)', cap_s)
                         when not subsec then '; start times not sub-second: gaps between rows not measured'
                         when hi_s is null then '; no connection resumes after a longer silence: idle timeout at least that (or none)'
                         else printf('; smallest gap between two rows of one unclosed connection above it %.3f s: idle timeout in [%.3f, %.3f] s',
                                     hi_s, lo_s, hi_s) end
                 || case when n_conf > 0 and subsec and lo_s < 0.95 * cap_s then printf('; but %d connections were split after a shorter silence (from %.3f s):'
                                                     || ' not one idle timeout for all rows (several settings, or another rule)', n_conf, conf_s)
                         else '' end
       end
from lo, hi, cap;
