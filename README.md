# flowlint

Checks a flow dataset (CSV or Parquet; CICFlowMeter-style or Zeek conn logs) for
what the flow extractor did to it: known bugs, dropped traffic, post-processing,
and which implementation produced it.

    pip install duckdb==2.0.0
    python3 flowlint.py 'path/to/*.csv' --name MyDataset [--json]

One SQL file per check in `checks/` (and `checks_zeek/` for Zeek logs); each
returns a verdict (fire, info, clean, n/a), counts and a message saying what
happened to the traffic. See PROTOCOL.md for the frozen check list and how
results on datasets are to be read.
