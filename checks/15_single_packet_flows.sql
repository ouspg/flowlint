-- Two effects on the smallest flows, told apart by the gap between the "two" packets:
-- * single_packet_flows_missing: stock CICFlowMeter writes a flow only if it has
--   more than one packet (FlowGenerator: `if (flow.packetCount() > 1)` on every
--   output path), so unanswered SYNs, filtered scan probes and lone UDP datagrams
--   are not in the dataset at all. Engelen et al.'s regeneration of CIC-IDS2017 has
--   252 in 2.1M (0.01%); Huang et al.'s fork keeps them on the main path.
-- * first_packet_twice: the Python cicflowmeter port (PyPI 0.3.0 to at least 0.5.0)
--   stores a flow's first packet when creating the flow and then adds it again. A
--   lone packet then becomes a two-packet flow whose packets have the same
--   timestamp (Flow IAT Max 0); real two-packet one-way flows have a gap (stock
--   CICFlowMeter on an internal capture: 1.8% with a zero gap).
with s as (
  select count(fwd_pkts) n,
         count(*) filter (where coalesce(fwd_pkts, 0) + coalesce(bwd_pkts, 0) = 1) one,
         count(*) filter (where fwd_pkts = 2 and coalesce(bwd_pkts, 0) = 0) two,
         count(*) filter (where fwd_pkts = 2 and coalesce(bwd_pkts, 0) = 0 and flow_iat_max = 0) two0,
         count(*) filter (where fwd_pkts = 2 and coalesce(bwd_pkts, 0) = 0 and flow_iat_max is not null) two_iat
  from f)
select 'single_packet_flows_missing',
       case when n < 10000 then 'n/a' when one < 0.001 * n then 'fire' else 'clean' end,
       one, n,
       printf('%d one-packet flows (%.3f%%)%s', one, 100.0 * one / nullif(n, 0),
              case when one < 0.001 * n and n >= 10000 then ': flows of a single packet (unanswered SYNs, lone datagrams) are (almost) not in the data; real traffic has many' else '' end)
from s
union all
-- The 10,000-row minimum is for single_packet_flows_missing (rare flows need
-- volume); first_packet_twice has its own (100 two-packet one-way flows).
select 'first_packet_twice',
       case when two_iat < 100 then 'n/a'
            when one < 0.001 * n and two0 > 0.5 * two_iat then 'fire' else 'clean' end,
       two0, two,
       printf('%d of %d two-packet one-way flows have both packets at the same instant (a lone packet counted twice looks like this)', two0, two)
from s;
