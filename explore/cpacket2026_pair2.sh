#!/bin/bash
# Second pcap/CSV pair from Training: download, pick a pcap with an attack-labelled CSV, run run E's pipeline.
set -u
B=http://bccc.laps.yorku.ca/BCCC-cPacket-IDS-2026
R=$HOME/datasets/flowlint/heldout/bccc-cpacket-ids-2026; W=$R/pair2; mkdir -p $W; cd $W
log(){ echo "$(date -Is) $*" >> $W/pair2.log; }
log start
[ -s csv.zip ] || curl -sS -C - --retry 5 -o csv.zip $B/CSVs/Training/CSV-training_part001.zip
[ -s pcap.zip ] || curl -sS -C - --retry 5 -o pcap.zip $B/PCAPs/Training/training_part001.zip
sha256sum csv.zip pcap.zip > SHA256SUMS; log downloaded
unzip -Z1 csv.zip > csv.list; unzip -Z1 pcap.zip | grep -v '/$' > pcap.list
log "csv members $(wc -l < csv.list), pcap members $(wc -l < pcap.list)"
pick=""
while read p; do
  b=$(basename "$p"); c=$(grep -m1 "/$b.csv\$\|^$b.csv\$" csv.list) || continue
  [ -n "$c" ] || continue
  n=$(unzip -p csv.zip "$c" | awk -F, 'NR==1{for(i=1;i<=NF;i++) if($i=="label") L=i; next} $L!="Benign"{k++} END{print k+0}')
  log "candidate $p <-> $c: $n non-Benign rows"
  [ -z "$pick" ] && pick="$p|$c|$n"
  if [ "$n" -gt 0 ]; then pick="$p|$c|$n"; break; fi
done < pcap.list
IFS='|' read P C N <<< "$pick"; log "picked $P <-> $C ($N non-Benign)"
unzip -p pcap.zip "$P" > pair.pcap; unzip -p csv.zip "$C" > released.csv
echo "$P|$C|$N" > picked.txt
~/work/ntlenv/bin/python ~/work/vxlan_decap_ntl.py pair.pcap pair.decapE.pcap --icmp --passthrough --max-depth=4 > decap.out
python3 -c "
import json; c=json.load(open('$R/pcap/ntl100E/config.json')); c['pcap_file_address']='$W/pair.decapE.pcap'; c['output_file_address']='$W/flows.csv'; json.dump(c,open('$W/config.json','w'),indent=1)"
log ntl start; /usr/bin/time -v ~/work/ntlenv/bin/ntlflowlyzer -c config.json > ntl.out 2>&1; log ntl done
cd $HOME/datasets/flowlint
FLOWLINT_MEMORY=8GB fl-venv/bin/python flowlint-e14/flowlint.py $W/released.csv --name pair2-released > $W/flowlint-released.out 2>&1
FLOWLINT_MEMORY=8GB fl-venv/bin/python flowlint-e14/flowlint.py $W/flows.csv --name pair2-reproduced > $W/flowlint-reproduced.out 2>&1
fl-venv/bin/python ~/work/residual.py $W/released.csv $W/flows.csv > $W/residual.out 2>&1
fl-venv/bin/python ~/work/count_diff.py $W/released.csv $W/flows.csv > $W/count_diff.out 2>&1
log all done; echo done > $W/pair2.done
