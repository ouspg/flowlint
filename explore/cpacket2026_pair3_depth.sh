#!/bin/bash
# Pair 3: try decapsulation depth limits 1..3 (ICMP-quoted packets read, non-VXLAN kept, idle 60 s).
W=$HOME/datasets/flowlint/heldout/bccc-cpacket-ids-2026/pair3; cd $W
run(){ D=$1; mkdir -p d$D
  ~/work/ntlenv/bin/python ~/work/vxlan_decap_ntl.py pair.pcap d$D/decap.pcap --icmp --passthrough --max-depth=$D > d$D/decap.out
  ~/work/ntlenv/bin/python -I -c "
import json; c=json.load(open('t60/config.json')); c['pcap_file_address']='$W/d$D/decap.pcap'; c['output_file_address']='$W/d$D/flows.csv'; json.dump(c,open('d$D/config.json','w'),indent=1)"
  ~/work/ntlenv/bin/ntlflowlyzer -c d$D/config.json > d$D/ntl.out 2>&1
  cd $HOME/datasets/flowlint
  fl-venv/bin/python ~/work/residual.py $W/released.csv $W/d$D/flows.csv > $W/d$D/residual.out 2>&1
  fl-venv/bin/python ~/work/count_diff.py $W/released.csv $W/d$D/flows.csv > $W/d$D/count_diff.out 2>&1; }
for D in 1 2 3; do run $D & done; wait; touch $W/depth.done
