-- Flag-count columns written under the wrong headers. CICFlowMeter up to commit
-- 50d668d (2018-03-07; fixed by 2021-04) wrote the eight flag counts in
-- HashMap<String,...>.keySet() order, which for these keys is RST, PSH, ECE, SYN,
-- ACK, FIN, URG, CWR, under headers in the order FIN, SYN, RST, PSH, ACK, URG,
-- CWE, ECE. Only ACK is under its own header: "SYN Flag Count" holds the PSH
-- count, "PSH Flag Count" the SYN count, "FIN" RST, "RST" ECE, "URG" FIN,
-- "CWE" URG, "ECE" CWR. That build counts flags only on a flow's first packet,
-- which is always forward, so "Fwd PSH Flags" equals the column headed "SYN Flag
-- Count" on every row, and "Fwd URG Flags" the column headed "CWE Flag Count".
-- CIC-IDS2017 and CSE-CIC-IDS2018 as released have it; Engelen et al.'s
-- regeneration does not. Rosay et al. (ICISSP 2022, doi:10.5220/0010774000003120)
-- reported SYN/PSH and FIN/URG as inverted; ahlashkari/CICFlowMeter#178
-- (2026-12-17) the Fwd PSH = SYN equality. Cause and full mapping from the code.
-- E6's SYN-less majority in CIC-IDS2017 as released is this permutation: the column it reads holds first-packet PSH.
-- The tell needs PSH on some first packets: if Fwd PSH Flags and the SYN and PSH
-- headers are equal on every row (all zero), nothing tells the orders apart.
-- Exploratory check (after v4.2, unregistered).
with r as (
  select fwd_psh, syn, psh, fwd_urg, cwr from f
  where (proto = 6 or proto is null) and fwd_psh is not null and syn is not null and psh is not null),
s as (
  select count(*) n,
         count(*) filter (where fwd_psh = syn) eq_syn,
         count(*) filter (where fwd_psh <> psh) ne_psh,
         count(*) filter (where fwd_psh > 0) fp,
         count(fwd_urg) filter (where cwr is not null) nu,
         count(*) filter (where fwd_urg = cwr) eq_urg
  from r)
select 'flag_columns_permuted',
       case when n = 0 then 'n/a'
            when fp = 0 or ne_psh = 0 then 'n/a'
            when eq_syn = n then 'fire'
            else 'clean' end,
       case when eq_syn = n and fp > 0 and ne_psh > 0 then n else 0 end, n,
       case when n = 0 then 'no Fwd PSH Flags, SYN and PSH Flag Count columns on TCP rows'
            when fp = 0 or ne_psh = 0 then 'Fwd PSH Flags is 0, or equal to PSH Flag Count, on every TCP row: the header order cannot be told'
            else printf('Fwd PSH Flags equals SYN Flag Count on %.1f%% and PSH Flag Count on %.1f%% of %d TCP rows',
                        100.0 * eq_syn / n, 100.0 * (n - ne_psh) / n, n)
              || case when nu > 0 then printf('; Fwd URG Flags equals CWE/CWR Flag Count on %.1f%%', 100.0 * eq_urg / nu) else '' end
              || case when eq_syn = n then '; flag counts in HashMap order (CICFlowMeter to 2018): SYN holds PSH, PSH holds SYN, FIN holds RST, RST holds ECE, URG holds FIN, CWE holds URG, ECE holds CWR; only ACK is right' else '' end
       end
from s;
