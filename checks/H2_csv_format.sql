-- scope: generic (applies to any flow extractor's output)
-- How the CSV files were written, from their raw bytes (table csvfmt, filled by
-- flowlint.py before the checks run; empty for Parquet):
-- * csv_format: line endings that switch inside a file (pieces saved by
--   different tools and concatenated), lines whose field count differs from the
--   header, repeated header lines, NUL bytes. Different endings in different
--   files, or a byte-order mark, are info: the files went through different tools.
-- * spreadsheet_row_cap: a file of exactly 1,048,575 data rows was saved through
--   a spreadsheet (Excel's limit); rows past the limit are lost.
-- * rows_dropped_by_reader: data lines in the files minus rows the CSV reader
--   returned; a tolerant reader skips rows it cannot parse without saying so.
with t as (select *, regexp_extract(file, '[^/]*$') base,
                  case when crlf > 0 and lf > 0 then 'mixed' when crlf > 0 then 'CRLF' else 'LF' end ending
           from csvfmt),
p as (select * from t where switches > 0 or bad_fields > 0 or header_repeats > 0 or nul),
c as (select * from t where lines = excel_max_rows()),
r as (select (select sum(lines - 1) from t) data_lines, (select count(*) from raw) read_rows)
select 'csv_format',
       case when (select count(*) from t) = 0 then 'n/a'
            when (select count(*) from p) > 0 then 'fire'
            when (select count(distinct ending) from t) > 1 or (select bool_or(bom) from t) then 'info'
            else 'clean' end,
       (select count(*) from p), (select count(*) from t),
       coalesce((select string_agg(base || ': ' || concat_ws('; ',
            case when switches > 0 then printf('line endings switch %d time(s), first at line %d (%d CRLF, %d LF lines)',
                                               switches, first_switch, crlf, lf) end,
            case when bad_fields > 0 then printf('%d lines with a field count other than the header''s %d, first at line %d',
                                                 bad_fields, fields, first_bad) end,
            case when header_repeats > 0 then printf('header line repeated %d times', header_repeats) end,
            case when nul then 'NUL bytes' end), '; ' order by base) from p) || '. ', '')
         || 'Line endings by file: ' || (select string_agg(ending || ' ' || n, ', ' order by ending)
                                         from (select ending, count(*) n from t group by 1))
         || case when (select bool_or(bom) from t) then '; byte-order mark' else '' end
union all
select 'spreadsheet_row_cap',
       case when (select count(*) from t) = 0 then 'n/a'
            when (select count(*) from c) > 0 then 'fire' else 'clean' end,
       (select count(*) from c), (select count(*) from t),
       printf('%d of %d files have exactly %d data rows, the most a spreadsheet holds (rows past it were cut off)',
              (select count(*) from c), (select count(*) from t), excel_max_rows() - 1)
         || coalesce(': ' || (select string_agg(base, ', ' order by base) from c), '')
union all
select 'rows_dropped_by_reader',
       case when (select count(*) from t) = 0 then 'n/a'
            when data_lines - (select sum(blank) from t) > read_rows then 'fire' else 'clean' end,
       data_lines - read_rows, data_lines,
       printf('%d data lines in the files, %d rows read (%d blank lines)',
              data_lines, read_rows, (select sum(blank) from t))
from r;
