#!/bin/bash
# Third pair: an attack-labelled Training file (SYN flood), run with idle timeouts 60 s and 300 s.
set -u
B=http://bccc.laps.yorku.ca/BCCC-cPacket-IDS-2026; M=bccc-cpacket-capture-batch-2.pcap6226
R=$HOME/datasets/flowlint/heldout/bccc-cpacket-ids-2026; W=$R/pair3; mkdir -p $W; cd $W
PY=$HOME/datasets/flowlint/fl-venv/bin/python
log(){ echo "$(date -Is) $*" >> $W/pair3.log; }
log start
$PY -I ~/work/zipget.py ~/work/ziplist.py $B/PCAPs/Training/training_part529.zip $M pair.pcap >> pair3.log
$PY -I ~/work/zipget.py ~/work/ziplist.py $B/CSVs/Training/CSV-training_part010.zip $M.csv released.csv >> pair3.log
sha256sum pair.pcap released.csv > SHA256SUMS; log fetched
~/work/ntlenv/bin/python ~/work/vxlan_decap_ntl.py pair.pcap pair.decapE.pcap --icmp --passthrough --max-depth=4 > decap.out
for T in 60 300; do
  mkdir -p t$T
  ~/work/ntlenv/bin/python -I -c "
import json; c=json.load(open('$R/pcap/ntl100E/config.json')); c['pcap_file_address']='$W/pair.decapE.pcap'; c['output_file_address']='$W/t$T/flows.csv'; c['activity_timeout']=$T; json.dump(c,open('$W/t$T/config.json','w'),indent=1)"
  log ntl $T start; ~/work/ntlenv/bin/ntlflowlyzer -c t$T/config.json > t$T/ntl.out 2>&1; log ntl $T done
  cd $HOME/datasets/flowlint
  $PY ~/work/residual.py $W/released.csv $W/t$T/flows.csv > $W/t$T/residual.out 2>&1
  $PY ~/work/count_diff.py $W/released.csv $W/t$T/flows.csv > $W/t$T/count_diff.out 2>&1
  cd $W
done
cd $HOME/datasets/flowlint
$PY -I ~/work/idle_bounds.py $W/released.csv > $W/idle_bounds.out 2>&1
FLOWLINT_MEMORY=40GB $PY flowlint-e14/flowlint.py $W/released.csv > $W/flowlint-released.out 2>&1
log all done; touch $W/pair3.done
