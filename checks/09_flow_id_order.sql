-- Flow ID convention, a lineage hint rather than a bug: the CICFlowMeter used for
-- CIC-IDS2017 as released writes the Flow ID with the endpoints in a fixed order
-- whatever the flow's direction (55% of rows differ from Src/Dst), Engelen et
-- al.'s regeneration follows Src/Dst (0.08% differ), and in the Engelen lineage
-- the flows emitted by our idle sweep differ on ~1%.
select 'flow_id_order',
       case when count(flow_id) = 0 or count(src_ip) = 0 then 'n/a' else 'info' end,
       count(*) filter (where flow_id is not null and not starts_with(flow_id, src_ip || '-')), count(flow_id),
       printf('Flow ID starts with the destination on %.2f%% of rows (%s)',
              100.0 * count(*) filter (where flow_id is not null and not starts_with(flow_id, src_ip || '-')) / nullif(count(flow_id), 0),
              case when count(*) filter (where flow_id is not null and not starts_with(flow_id, src_ip || '-')) > 0.3 * count(flow_id)
                   then 'endpoint order fixed, not the flow direction'
                   else 'follows the flow direction' end)
from f;
