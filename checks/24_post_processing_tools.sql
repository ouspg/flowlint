-- scope: generic (applies to any flow extractor's output)
-- Which tools the CSV went through after the extractor, from what they leave in the
-- text (tables pidx and numfmt, filled by flowlint.py from the raw values; empty for
-- Parquet). A re-save can rewrite what the other checks read as the extractor's own
-- (CIC-DDoS2019's timestamps are pandas', not CICFlowMeter V3's):
-- * pandas_index: a first column named "Unnamed: 0" (or unnamed) holding integers is
--   the DataFrame index saved with to_csv. Values missing between its smallest and
--   largest in a file: rows dropped, sampled or filtered after the index was made.
--   Values repeated in a file: several DataFrames, each with its own index from 0,
--   concatenated (CIC-DDoS2019's Syn.csv: 1.58M rows, index 0 to 805,244).
-- * number_rewritten: doubles of 1e7 or more show who wrote them: Java
--   (Double.toString, every Java CICFlowMeter line) writes 2.9999E7; Python writes a
--   whole number as 29999000.0; NetFlowMeter (.NET) and spreadsheets write
--   29999000; other decimals (29999000.5) come from Python or .NET alike, and
--   smaller values look the same from every writer ("can't say"). Python's form in
--   a file from another extractor means the column was rewritten by Python; plain
--   digits in a Java-only lineage, by a spreadsheet or another tool (CIC-IDS2017's
--   Friday-Afternoon-DDos file, alone of its eight); both Java's and another form
--   in one column, that part of the rows was (CIC-DDoS2019: Flow IAT columns in
--   Python's form, Flow Bytes/s in Java's, Syn.csv's Flow Bytes/s mixed). A
--   spreadsheet's General format (or printf) writes 1.45E+07: three significant
--   digits mean the value was rounded (CIPMAIDS2023's Flow Bytes/s and IATs). Integer columns (counts,
--   ports, protocol, flags, duration: integers in every extractor) written as 3.0
--   went through a float column (pandas, an integer column with a missing value).
-- * post_processing_tools: the evidence by tool, together with the CSV and row
--   checks: spreadsheet (a file of exactly 1,048,575 or 65,535 data rows; timestamps
--   without seconds), pandas/Python (the two above), concatenation (line endings
--   switching inside a file, repeated header lines, repeated index values, a
--   source-file column), deduplication or merging (no 5-tuple ever repeats in a
--   large dataset).
with ix as (select sum(n) n, sum(greatest(hi - lo + 1 - nd, 0)) missing, sum(ints - nd) repeated,
                   count(*) files, count(*) filter (where ints > nd) refiles, min(lo) lo, max(hi) hi from pidx),
nf as (select * from numfmt),
ints as (select string_agg(col, ', ' order by col) cols, count(*) k from nf
         where kind = 'int' and n > 0 and dotzero > 0.5 * n),
-- The Python port writes Python's form itself, so for it only the int test applies.
py_native as (select lineage_name() = 'Python cicflowmeter port (snake_case names)' p),
-- Lineages written only by Java code (Engelen's label also matches NetFlowMeter).
java_only as (select lineage_name() in ('CICFlowMeter (ahlashkari) or unknown fork',
    'CICFlowMeter-V3 as released with CIC-IDS2017 (space-prefixed names)',
    'Huang et al. (fix/packet-segment-lengths)', 'LSPR fork (Dijk et al.)') j),
big as (select coalesce(sum(big), 0) big, coalesce(sum(big_e), 0) java, coalesce(sum(big_py), 0) py,
               coalesce(sum(big_plain), 0) plain, coalesce(sum(big_frac), 0) frac,
               coalesce(sum(big_sci), 0) sci, coalesce(sum(big_sci3), 0) sci3,
               string_agg(col, ', ' order by col) filter (where big_sci > 0) scicols,
               string_agg(col, ', ' order by col) filter (where big_py > 0) pycols,
               string_agg(col, ', ' order by col) filter (where big_plain > 0) plaincols,
               string_agg(col, ', ' order by col) filter (where big_e > 0 and big_py + big_plain + big_sci = 0) javacols,
               string_agg(col, ', ' order by col) filter (where big_e > 0 and big_py + big_plain + big_sci > 0) mixed
        from nf where kind = 'double'),
-- No extractor writes 1.45E+07; plain digits only matter where the extractor writes E.
spread as (select ((select j from java_only) and (select plain from big) > 0) or (select sci from big) > 0 s),
rewritten as (select (select k from ints) > 0 or (not (select p from py_native) and (select py from big) > 0)
                     or (select s from spread) r),
ts as (select count(*) n,
              count(*) filter (where regexp_matches(ts_raw, '^\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}$')) nosec
       from f where ts_raw is not null and ts_raw <> ''),
k as (select count(*) n, count(distinct (src_ip, src_port, dst_ip, dst_port, proto)) keys,
             count(distinct source_file) files from f where src_ip is not null),
c as (select count(*) filter (where lines - 1 in (excel_max_rows() - 1, 65535)) capped,
             count(*) filter (where switches > 0) switched, count(*) filter (where header_repeats > 0) repeats,
             count(*) files from csvfmt),
ev as (
  select 'spreadsheet' tool, concat_ws('; ',
           case when (select capped from c) > 0 then printf('%d files at a spreadsheet''s row limit', (select capped from c)) end,
           case when (select nosec from ts) > 0.5 * (select n from ts) then 'timestamps without seconds' end,
           case when (select j from java_only) and (select plain from big) > 0 then 'doubles in plain digits where the extractor writes E notation (' || (select plaincols from big) || ')' end,
           case when (select sci from big) > 0 then printf('doubles as 1.45E+07 (%s), %d of %d with three or fewer significant digits: rounded',
                (select scicols from big), (select sci3 from big), (select sci from big)) end) what
  union all
  select 'pandas/Python', concat_ws('; ',
           case when (select count(*) from pidx) > 0 then printf('saved index column "%s"', index_column()) end,
           case when (select k from ints) > 0 then 'integers written as floats (' || (select cols from ints) || ')' end,
           case when not (select p from py_native) and (select py from big) > 0
                then 'doubles in Python''s form (' || (select pycols from big) || ')' end)
  union all
  select 'concatenation', concat_ws('; ',
           case when (select switched from c) > 0 then printf('line endings switch in %d files', (select switched from c)) end,
           case when (select repeats from c) > 0 then printf('header repeated in %d files', (select repeats from c)) end,
           case when (select refiles from ix) > 0 then printf('index values repeated in %d files (DataFrames concatenated)', (select refiles from ix)) end,
           case when (select files from k) > 1 then printf('%d source files in a column', (select files from k)) end)
  union all
  select 'deduplication or merging', case when (select n from k) >= 100000 and (select keys from k) = (select n from k)
           then 'every 5-tuple exactly once' end)
select 'pandas_index',
       case when (select count(*) from pidx) = 0 then 'n/a'
            when (select missing from ix) > 0 then 'fire' else 'info' end,
       (select missing from ix), (select n from ix),
       case when (select count(*) from pidx) = 0 then 'no saved index column'
            else printf('column "%s" is a saved pandas index in %d files (values %d to %d); %d values missing within the files'' ranges (rows dropped, sampled or filtered after it was made); %d repeated (DataFrames concatenated)',
                        index_column(), (select files from ix), (select lo from ix), (select hi from ix),
                        (select missing from ix), (select repeated from ix)) end
union all
select 'number_rewritten',
       case when (select count(*) from nf) = 0 then 'n/a'
            when (select r from rewritten) then 'info' else 'clean' end,
       (select py from big) + (select sci from big)
         + case when (select j from java_only) then (select plain from big) else 0 end, (select big from big),
       concat_ws('; ',
         case when (select k from ints) > 0 then 'integers written as floats in ' || (select cols from ints) end,
         case when (select big from big) = 0 then 'no doubles >= 1e7 (smaller ones look the same from every writer)'
              else printf('doubles >= 1e7: %d Java (2.9999E7), %d Python (29999000.0), %d plain digits (29999000), %d spreadsheet or printf (1.45E+07; %d rounded to three or fewer significant digits), %d other decimals (can''t say)',
                          (select java from big), (select py from big), (select plain from big), (select sci from big),
                          (select sci3 from big), (select frac from big)) end,
         case when (select p from py_native) then 'Python''s form is the Python port''s own' end,
         case when not (select p from py_native) and (select py from big) > 0
              then 'rewritten by Python: ' || (select pycols from big) end,
         case when (select j from java_only) and (select plain from big) > 0 then 'plain digits where the extractor writes E notation (a spreadsheet or another tool): ' || (select plaincols from big) end,
         case when (select sci from big) > 0 then 'a spreadsheet''s or printf''s E+NN form (rounded where short): ' || (select scicols from big) end,
         case when (select javacols from big) is not null then 'as written by Java: ' || (select javacols from big) end,
         case when (select mixed from big) is not null then 'both forms (part of the rows rewritten): ' || (select mixed from big) end)
union all
select 'post_processing_tools',
       case when (select count(*) from ev where what <> '') > 0 then 'info' else 'clean' end,
       (select count(*) from ev where what <> ''), 4,
       coalesce((select string_agg(tool || ': ' || what, '. ' order by tool) from ev where what <> ''),
                'no trace of a spreadsheet, pandas, concatenation or deduplication');
