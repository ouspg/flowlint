-- scope: generic (applies to any flow extractor's output)
-- Traces of what was done to the CSV after extraction:
-- * exact duplicate rows: not deduplicated (identical flows double-count in
--   training and can sit on both sides of a train/test split);
-- * no 5-tuple ever repeats in a large dataset: deduplicated or merged on the
--   5-tuple after extraction (real traffic reuses 5-tuples; the split checks are
--   then 0% by construction);
-- * a source-file column: several runs merged.
with k as (
  select count(*) n,
         count(distinct (src_ip, src_port, dst_ip, dst_port, proto)) keys,
         count(distinct source_file) files
  from f where src_ip is not null),
-- Duplicates by row hash (64-bit; a collision would only undercount), among
-- rows that are not empty; empty rows (CIC-IDS2017: 288,602) are counted apart.
-- Without any address, timestamp or packet-count column (another extractor's
-- feature set, CIC-IoT2023), an empty row is one whose every field is blank;
-- v2 counted every row there as empty (v2.0.1, rule 3).
e as (select case when (select count(src_ip) + count(ts) + count(fwd_pkts) from f) > 0
                  then (select count(*) filter (where src_ip is null and ts is null and fwd_pkts is null) from f)
                  else (select count(*) filter (where coalesce(concat_ws('', *columns(*)), '') = '') from raw)
             end empty),
d as (select count(*) - count(distinct hash(r)) - greatest((select empty from e) - 1, 0) dups from raw r)
select 'post_processing',
       case when (select count(*) from raw) = 0 then 'n/a'
            when (select dups from d) > 0 or (select empty from e) > 0 or (n >= 100000 and keys = n) then 'fire'
            when files > 1 then 'info' else 'clean' end,
       (select dups from d), (select count(*) from raw),
       printf('%d exact duplicate rows; %d empty rows; %s; %s',
              (select dups from d), (select empty from e),
              case when n = 0 then 'no address columns'
                   when n >= 100000 and keys = n then printf('every one of %d rows is a distinct 5-tuple (deduplicated or merged on the 5-tuple?)', n)
                   else printf('%.1f%% of rows reuse a 5-tuple', 100.0 * (n - keys) / n) end,
              case when files > 1 then printf('%d source files merged', files) else 'no source-file column' end)
from k;
