-- scope: generic
-- Header lengths no packet can have: a forward or backward header length that is
-- negative, not zero on a direction without packets, or, on IPv4 rows, above 150
-- bytes a packet (IPv4 and TCP headers are at most 60 bytes each, Ethernet 14, two
-- VLAN tags 8, whatever an extractor counts as the header). IPv6 rows are tested
-- for the sign only: extension headers have no upper bound.
-- In CICFlowMeter builds the header length comes from jnetpcap 1.4's
-- JHeader.getHeaderLength(), a native unsigned 32-bit field returned as a signed
-- int. Every CICFlowMeter build and fork ships 1.4 (r1425 or r1500); jNetPcap 3.x
-- is a rewrite with another API (Java FFM), not a fix of it. A header object
-- raced across threads returns -1 (reproduced with jnetpcap 1.4.r1425 and
-- r1500, Linux and Windows DLLs, explore/hdr_bound.md); the
-- live-capture code warns that jnetpcap is not multi-threaded. CIC-DDoS2019
-- mixes 8, -1 and the flow's destination address read as an int32 a packet
-- (192.168.50.4 = -1062718972), which carries the victim, and so the label, into a
-- feature column; the address values were not reproduced. A column shift from a
-- spreadsheet gives such values too, without either pattern.
-- Exploratory check (explore/hdr_bound.py, predictions in 6dfa905); not registered.
-- Control: every public build on the canaries, clean; CIC-DDoS2019, 13.1 M rows.
with r as (
  -- v4.2: packet counts stay NULL when the column is missing (a 0 would make every header "without packets");
  -- NaN header values are left out (DuckDB orders NaN above every number)
  select case when isfinite(fwd_hdr_len) then fwd_hdr_len end fh, case when isfinite(bwd_hdr_len) then bwd_hdr_len end bh,
         fwd_pkts fp, bwd_pkts bp,
         coalesce(v6, false) v6,
         case when not coalesce(v6, false) then
           try_cast(split_part(dst_ip, '.', 1) as bigint) * 16777216 + try_cast(split_part(dst_ip, '.', 2) as bigint) * 65536
           + try_cast(split_part(dst_ip, '.', 3) as bigint) * 256 + try_cast(split_part(dst_ip, '.', 4) as bigint) end da
  from f where fwd_hdr_len is not null or bwd_hdr_len is not null),
a as (
  select *, case when da >= 2147483648 then da - 4294967296 else da end d32,
         fh < 0 fneg, bh < 0 bneg,
         (fp = 0 and fh <> 0) or (bp = 0 and bh <> 0) nopk,
         not v6 and ((fp > 0 and fh / fp > 150) or (bp > 0 and bh / bp > 150)) big
  from r),
b as (
  select *, coalesce(fneg or bneg or nopk or big, false) bad,
         -- the CIC-DDoS2019 pattern: the forward total is a times the address plus -1 to 60 bytes a packet
         -- (any impossible total: an address under 128.0.0.0 is a positive int32)
         coalesce((fh < 0 or (fp > 0 and fh / fp > 150)) and d32 <> 0 and round(fh / d32) between 1 and fp
                  and fh - round(fh / d32) * d32 between -(fp - round(fh / d32)) and 60 * (fp - round(fh / d32)), false) addr,
         coalesce(fp > 0 and fh = -fp, false) m1
  from a),
s as (
  select count(*) n, count(*) filter (where bad) k,
         count(*) filter (where coalesce(fneg or bneg, false)) neg,
         count(*) filter (where coalesce(big, false)) ovr,
         count(*) filter (where coalesce(nopk, false)) np,
         count(*) filter (where addr) ad, count(*) filter (where m1) m1
  from b)
select 'impossible_header_length',
       case when n = 0 then 'n/a' when k >= 5 then 'fire' when k > 0 then 'info' else 'clean' end,
       k, n,
       case when n = 0 then 'no header-length column'
            else printf('%d rows with a header length no packet can have: %d negative, %d over 150 bytes a packet (IPv4), %d with a header on a direction without packets', k, neg, ovr, np)
              || case when ad + m1 >= 5 and ad + m1 >= 0.5 * k then printf('; %d forward totals are a flow''s destination address read as a 32-bit integer (with 8 or -1 for other packets), %d are -1 a packet: the jnetpcap pattern of CIC-DDoS2019', ad, m1) else '' end
       end
from s;
