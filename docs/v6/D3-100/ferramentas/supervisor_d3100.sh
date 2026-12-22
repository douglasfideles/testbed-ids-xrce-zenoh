#!/bin/bash
# supervisor_d3100.sh <zenoh|xrce> — conduz a rodada D3-100 sozinho até o fim (AJUSTE-NLBUF.md, adendo 18/12).
# Uma instância por protocolo (flock); o cron chama a cada 15 min e no boot: se já estiver rodando, sai na hora.
# Escada de configurações (P:buffer). Falha sistemática -> próximo degrau; mesma config com fatia faltando -> retoma
# (d2_wifi_full.sh pula fatias com DONE); queda/reboot -> limpa e retoma. Mudar só P mantém as fatias aceitas; mudar o
# buffer recomeça do zero (o dataset não mistura buffers; a anterior vai para <out>.rej-<data>).
# Só para de vez (ALERTA-SUP-<proto>.txt) quando a escada acaba, falta disco ou caiu mais de MAX_CRASH vezes.
# 18/12 noite (RESPAWN-XRCE.md, adendo AUTO): (1) cada fatia aceita passa pela checagem de nós ativos (taxa_min.py +
# aval_respawn.py sobre o pcap); reprovada -> a fatia vai para slice<N>.rej-nos-<data> e é refeita (XRCE estrito; Zenoh só
# perda grande); NOS_MAX_REJ reprovações no degrau -> sobe degrau. (2) FATAL (descartes fora de ataque, 4 rejeições)
# sobe degrau em vez de parar, contando só o degrau atual. (3) rc!=0 do wifi_round = queda (retoma). (4) disco baixo:
# apaga as rodadas rejeitadas mais antigas deste protocolo (<out>.rej-*) antes de alertar.
# 19/12 (Douglas: "sempre ajustar quando parar"): (5) sentinela de congelamento vigiada pelo supervisor: se a trava
# dela estiver livre ou o último bloco tiver >300 s com a rodada viva, relança (a f5 do Zenoh rodou sem sentinela porque
# o para() matou a antiga mas o stall.py filho segurou a trava ~15 s e o wifi_round novo achou que ela estava ativa).
# para() mata também o stall.py e espera a trava soltar. (6) Rejeição só por falta de monitoração (sentinela-cobertura,
# rcvbuf-sem-amostra) não conta como falha de dado. (7) "lote 1 inteiro rejeitado" (regra do Douglas) vale só para o lote
# 1 da rodada (invocação que começou com 0 fatias aceitas), não para o 1º lote depois de um recuo de P. (8) Escada
# esgotada não para mais: AUTO-REPARO = volta ao último degrau com contadores zerados e relança (até MAX_REP vezes).
# (9) MEDE a cada 30 min: tamanho/crescimento do pcap de cada fatia em captura, idade da sentinela, descartes do wmediumd.
# Fim normal: 12 fatias com DONE e rc=0 -> RTT -> FIM-<proto>.txt.
set -u
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin   # cron do root vem só com /usr/bin:/bin (sem sysctl)
P=${1:?proto}; T=/root/runs/v6/D3-100; H=$T/ferramentas; ST=$T/sup-$P.state; LOG=$T/supervisor-$P.log
exec 9> "$T/sup-$P.lock"; flock -n 9 || exit 0
exec >> "$LOG" 2>&1
[ -f "$T/FIM-$P.txt" ] && exit 0
[ -f "$T/ALERTA-SUP-$P.txt" ] && exit 0
B=/root/runs/v6
if [ "$P" = zenoh ]; then
  SCN_BASE=/root/testbed-d2wifi/d2-emulation/wifi/v62/d3v62-zenoh-n100.env; RUN=/root/runs/v6/pilotos/V62/shadow
  OUT=$B/d3-zenoh-n100; NOME=D3-wifi-v6.2-n100; IPB=10.0.1; MIN_GB=40
  LADDER=(2:16777216 1:16777216)   # adendo: buffer fixo; só recua P=2 -> P=1 uma vez
  NOS_ENV="NOS_FIM_MIN=90 NOS_POS_MIN=90 NOS_POS_GAP_S=240"   # Zenoh: mirror não sai sozinho; só perda grande reprova (f1: 98-99 no fim)
else
  SCN_BASE=/home/ubuntu/testbed-d2wifi/d2-emulation/wifi/d3-100/d3v6-xrce-n100.env; RUN=/home/ubuntu/testbed-d2wifi
  OUT=$B/d3-xrce-n100; NOME=D3-wifi-v6-n100; IPB=10.0.0; MIN_GB=30
  LADDER=(2:67108864 1:67108864)
  NOS_ENV="NOS_FIM_MIN=98 NOS_POS_MIN=95 NOS_POS_GAP_S=240"   # XRCE com respawn: critério do piloto (A100 19:20 passou com 100)
fi
NOS_MAX_REJ=3
W=$RUN/d2-emulation/wifi; NSL=12; MAX_INV=3; MAX_CRASH=6; LIM_FORA=10000; MAX_REP=3; MED_S=1800
ts() { date -u '+%F %T'; }
say() { echo "$(ts) $*"; }
idx=0; inv=0; inv_idx=0; crash=0; base=0; bdeg=0; nosrej=0; f0=0; rep=0
[ -f "$ST" ] && . "$ST"
save() { echo "idx=$idx inv=$inv inv_idx=$inv_idx crash=$crash base=$base bdeg=$bdeg nosrej=$nosrej f0=$f0 rep=$rep" > "$ST"; }
fim_alerta() { say "ALERTA-SUP: $*"; echo "$(ts) $*" >> "$T/ALERTA-SUP-$P.txt"; para; exit 1; }
para() {
  local pat='[w]ifi_round\.sh|[d]2_wifi_full\.sh|[r]un_wifi\.sh|[s]entinel_stall\.sh|[v]ps_stats\.sh|[l]wip_rst\.py|[a]ccept_slice\.sh|[a]ccept_v6\.py|[r]tt_rodada\.sh|[f]ila_d3100\.sh|[d]iag/stall\.py'
  local p; p=$(pgrep -f "$pat" | grep -vx -e "$$" -e "$PPID"); [ -n "$p" ] && kill $p 2>/dev/null; sleep 5
  p=$(pgrep -f "$pat" | grep -vx -e "$$" -e "$PPID"); [ -n "$p" ] && kill -9 $p 2>/dev/null
  docker ps -q --filter ancestor=d2/analysis | xargs -r docker rm -f > /dev/null 2>&1
  FORCE=1 "$W/wifi_cleanup_all.sh"; pkill -x tcpdump 2>/dev/null
  [ -f "$OUT/stall.jsonl.lock" ] && { flock -w 120 "$OUT/stall.jsonl.lock" true || say "AVISO: trava da sentinela ainda presa após 120 s"; }
  true
}
sentinela() { # rodada viva: garante sentinela viva e escrevendo
  local L="$OUT/stall.jsonl" pid ult idade
  pid=$(pgrep -f '[w]ifi_round\.sh' | head -1); [ -n "$pid" ] || return 0
  if [ -f "$L.lock" ] && ! flock -n "$L.lock" true 2>/dev/null; then
    ult=$(tail -1 "$L" 2>/dev/null | sed -n 's/.*"t1": \([0-9]*\).*/\1/p')
    idade=$(( $(date +%s) - ${ult:-0} ))
    [ "$idade" -le 300 ] && return 0
    say "SENTINELA presa (último bloco há ${idade}s): mato e relanço"
    pkill -f '[s]entinel_stall\.sh' ; pkill -f '[d]iag/stall\.py'; flock -w 120 "$L.lock" true
  fi
  nohup setsid bash "$W/sentinel_stall.sh" "$L" "$pid" > /dev/null 2>&1 < /dev/null 9>&- &
  sleep 3; say "SENTINELA relançada em $L (vigia wifi_round pid $pid)"
}
mede() { # medição periódica de progresso (só registro)
  local agora ult r pc tam ant tx L="$OUT/stall.jsonl" M="$T/sup-$P.mede"
  agora=$(date +%s); ult=$(cat "$M.t" 2>/dev/null || echo 0)
  [ $((agora - ult)) -ge $MED_S ] || return 0; echo "$agora" > "$M.t"
  local sent; sent=$(tail -1 "$L" 2>/dev/null | sed -n 's/.*"t1": \([0-9]*\).*/\1/p')
  local lin="MEDE feitas=$(feitas)/$NSL sentinela_idade=$(( agora - ${sent:-0} ))s"
  for r in "$OUT"/main/$P/slice*; do
    [ -d "$r" ] && [[ $r != *.* ]] && [ -f "$r/READY" ] && [ ! -f "$r/ACCEPT" ] || continue
    pc="$r/capture/$P.pcap"; [ -f "$pc" ] || continue
    tam=$(( $(stat -c %s "$pc") / 1048576 )); ant=$(grep "^$(basename "$r") " "$M" 2>/dev/null | tail -1 | cut -d' ' -f2)
    tx=$([ -n "$ant" ] && echo "$(( (tam - ant) * 60 / (MED_S / 60) ))MB/h" || echo "?")
    echo "$(basename "$r") $tam" >> "$M"
    lin="$lin | $(basename "$r") pcap=${tam}MB cresc=$tx idade_pcap=$(( agora - $(stat -c %Y "$pc") ))s"
  done
  lin="$lin | wmd: $(tail -200 "${L%.jsonl}.wmd.log" 2>/dev/null | awk '{print $3, $NF}' | sort -u -k1,1 | tr '\n' ' ')"
  say "$lin"
}
rodando() { pgrep -f '[w]ifi_round\.sh' > /dev/null; }
feitas() { ls "$OUT"/main/$P/slice*/DONE 2>/dev/null | wc -l; }
cfg() { PP=${LADDER[$idx]%%:*}; BUF=${LADDER[$idx]#*:}; NSCN=${SCN_BASE%.env}-nlbuf-$BUF.env; }
lanca() {
  cfg
  local livre; livre=$(df -BG --output=avail / | tail -1 | tr -dc 0-9)
  [ "$(feitas)" -ge "$NSL" ] && MIN_GB=15   # (11) só falta a finalização: precisa de ~10 GB, não do espaço de captura
  local velha
  while [ "$livre" -lt "$MIN_GB" ]; do
    velha=""; for d in $(ls -dtr "$OUT".rej-* "$OUT"/main/$P/slice*.rej-nos-* 2>/dev/null); do
      [ -n "$(find "$d" -name '*.pcap' -size +1M -print -quit)" ] && { velha=$d; break; }; done
    if [ -z "$velha" ]; then   # (10) 19/12: sem rejeitada para apagar -> guarda_disco manda a fila para o Drive; não para
      say "disco ${livre} GB < ${MIN_GB}: chamo guarda_disco (backup no Drive + apaga itens da fila /root/guarda/fila.txt)"
      LIVRE_MIN_GB=$MIN_GB LIVRE_ALVO_GB=$((MIN_GB + 10)) flock -w 21600 /root/guarda/guarda.lock true
      LIVRE_MIN_GB=$MIN_GB LIVRE_ALVO_GB=$((MIN_GB + 10)) bash /root/guarda/guarda_disco.sh
      livre=$(df -BG --output=avail / | tail -1 | tr -dc 0-9)
      [ "$livre" -ge "$MIN_GB" ] && break
      say "disco ainda ${livre} GB < ${MIN_GB} depois do guarda_disco; tento de novo no próximo cron (sem ALERTA)"; exit 0
    fi
    say "disco ${livre} GB < ${MIN_GB}: apago os pcaps da rejeitada $velha ($(du -sh "$velha" | cut -f1); logs e resumos ficam)"
    find "$velha" -name '*.pcap' -size +1M -delete
    livre=$(df -BG --output=avail / | tail -1 | tr -dc 0-9)
  done
  [ "$(sysctl -n net.core.rmem_max)" -ge "$BUF" ] || sysctl -w net.core.rmem_max=67108864 > /dev/null
  sed "s/^WMD_NL_RCVBUF=.*/WMD_NL_RCVBUF=$BUF/" "$SCN_BASE" > "$NSCN"
  [ "$(grep -c "^WMD_NL_RCVBUF=$BUF\$" "$NSCN")" = 1 ] || fim_alerta "não consegui gerar $NSCN"
  rodando && { say "wifi_round já rodando; não lanço outro"; return; }
  f0=$(feitas)
  inv=$((inv + 1)); inv_idx=$((inv_idx + 1)); base=$(wc -l < "$OUT/round.log" 2>/dev/null || echo 0); save
  rm -f "$T/round-$P.rc"
  say "LANÇA inv=$inv degrau=$idx (P=$PP buf=$BUF; tentativa $inv_idx deste degrau) cenário $NSCN md5 $(md5sum "$NSCN" | cut -c1-12) feitas=$(feitas)/$NSL livre=${livre}G"
  nohup setsid bash -c "cd '$RUN' && SLICES_PARALLEL=$PP bash d2-emulation/wifi/wifi_round.sh '$NSCN' '$OUT' > '$T/round-$P-inv$inv.out' 2>&1; echo \$? > '$T/round-$P.rc'" > /dev/null 2>&1 < /dev/null 9>&- &
  sleep 60
}
sobe_degrau() {
  local velho=${LADDER[$idx]#*:}
  idx=$((idx + 1)); inv_idx=0
  if [ $idx -ge ${#LADDER[@]} ]; then
    idx=$((idx - 1)); rep=$((rep + 1))
    [ $rep -gt $MAX_REP ] && { save; fim_alerta "escada esgotada ($*) e $MAX_REP auto-reparos já feitos"; }
    say "AUTO-REPARO #$rep/$MAX_REP: escada esgotada ($*); fico no degrau ${LADDER[$idx]} com contadores zerados e relanço"
  fi
  para
  cfg
  if [ "$BUF" != "$velho" ] && [ -d "$OUT" ]; then mv "$OUT" "$OUT.rej-$(date -u +%m%d%H%M%S)"; base=0; say "buffer mudou ($velho -> $BUF): rodada anterior guardada, recomeça do zero"; fi
  bdeg=$(wc -l < "$OUT/round.log" 2>/dev/null || echo 0); nosrej=0
  save; say "SOBE DEGRAU -> $idx (${LADDER[$idx]}): $*"
  lanca
}
avalia() { # resultados da rodada; devolve motivo (vazio = ok). "FATAL: ..." = para de vez; outro = sobe degrau
  [ -f "$OUT/round.log" ] || return 0
  local re='^[0-9-]+ [0-9:]+ +(OK|FALHOU) '
  local A L G; mapfile -t A < <(grep -E "$re" "$OUT/round.log")                                # toda a rodada (registro)
  mapfile -t G < <(tail -n +$((bdeg + 1)) "$OUT/round.log" | grep -E "$re")                   # só o degrau atual
  mapfile -t L < <(tail -n +$((base + 1)) "$OUT/round.log" | grep -E "$re")                   # só esta invocação
  local na=${#A[@]} n=${#L[@]} ftot=0 i ln lote1=0 fora_alto="" sl fa vistos C5=""
  local mon='sentinela-cobertura|rcvbuf-sem-amostra'   # só monitoração: não conta (o dado não foi julgado)
  for ln in "${G[@]}"; do [[ $ln == *" FALHOU "* ]] && ! [[ $ln =~ $mon ]] && ftot=$((ftot + 1)); done
  for ((i = 0; i < n && i < PP; i++)); do [[ ${L[$i]} == *" FALHOU "* ]] && ! [[ ${L[$i]} =~ $mon ]] && lote1=$((lote1 + 1)); done
  [ "$na" -gt 0 ] && C5=$(python3 "$H/c5_nlbuf.py" --rodada "$OUT" "$P" 2>&1)
  # registro por resultado novo (cursor = nº absoluto de resultados já registrados nesta rodada)
  vistos=$(cat "$T/sup-$P.vistos" 2>/dev/null || echo 0); [ "$vistos" -gt "$na" ] && vistos=0
  while [ "$vistos" -lt "$na" ]; do
    ln=${A[$vistos]}; sl=$(echo "$ln" | grep -oE "$P:[0-9]+" | head -1 | cut -d: -f2)
    say "RESULTADO $(echo "$ln" | cut -c21-220) | $(echo "$C5" | grep "^slice$sl " | tail -1)" >&2
    vistos=$((vistos + 1)); echo "$vistos" > "$T/sup-$P.vistos"
  done
  for sl in $(printf '%s\n' "${G[@]}" | grep -oE "$P:[0-9]+" | cut -d: -f2 | sort -un); do
    fa=$(echo "$C5" | grep "^slice$sl " | grep -oE 'fora_ataque=[0-9]+' | cut -d= -f2)
    [ -n "$fa" ] && [ "$fa" -gt "$LIM_FORA" ] && fora_alto="$fora_alto slice$sl=$fa"
  done
  [ -n "$fora_alto" ] && { echo "descartes fora das janelas de ataque > $LIM_FORA:$fora_alto"; return; }
  [ $ftot -ge 4 ] && { echo "$ftot rejeições neste degrau"; return; }
  [ $nosrej -ge $NOS_MAX_REJ ] && { echo "$nosrej fatias com nós perdidos neste degrau"; return; }
  [ "${f0:-0}" -eq 0 ] && [ $n -ge $PP ] && [ $lote1 -eq $PP ] && { echo "lote 1 inteiro rejeitado"; return; }
}
checa_nos() { # fatias aceitas (DONE) ainda não checadas: nós ativos por minuto no pcap. $1 = idade mínima do DONE (s)
  local d R key v idade_min=${1:-120}
  for d in "$OUT"/main/$P/slice*/DONE; do
    [ -f "$d" ] || continue; R=$(dirname "$d"); key="$(basename "$R"):$(stat -c %Y "$d")"
    grep -qxF "$key" "$T/sup-$P.nos" 2>/dev/null && continue
    [ $(( $(date +%s) - $(stat -c %Y "$d") )) -ge "$idade_min" ] || continue
    [ -s "$R/capture/$P.pcap" ] && [ -s "$R/labels/labels-$P-emu.csv" ] || { echo "$key" >> "$T/sup-$P.nos"; say "NOS $key sem pcap/rótulos; pulo"; continue; }
    nice -n 19 ionice -c3 docker run --rm --network none -v "$H/taxa_min.py:/t.py:ro" -v "$R/capture:/cap:ro" --entrypoint python3 d2/analysis -I /t.py "/cap/$P.pcap" 60 > "$R/nos_min.txt" 2>&1
    v=$(env $NOS_ENV python3 "$H/aval_respawn.py" "$R/nos_min.txt" "$R/labels/labels-$P-emu.csv" 100 2>&1 | tail -2 | tr '\n' ' ')
    echo "$key" >> "$T/sup-$P.nos"
    if [[ $v == *"VEREDITO PASSA"* ]]; then say "NOS $key PASSA | $v"
    elif [[ $v == *"VEREDITO REPROVA"* ]]; then
      nosrej=$((nosrej + 1)); save
      mv "$R" "$R.rej-nos-$(date -u +%m%d%H%M%S)"; say "NOS $key REPROVA ($nosrej no degrau): fatia guardada e será refeita | $v"
    else say "NOS $key sem veredito (não reprovo): $v"; fi
  done
}
cfg; say "supervisor $P ativo (pid $$; estado: idx=$idx inv=$inv inv_idx=$inv_idx crash=$crash; degrau ${LADDER[$idx]}; feitas=$(feitas)/$NSL)"
while :; do
  cfg
  if rodando; then
    idade=$(( $(date +%s) - $(stat -c %Y "$OUT/round.log" 2>/dev/null || date +%s) ))
    if [ "$idade" -gt 18000 ]; then say "round.log parado há ${idade}s: rodada travada; paro e retomo"; para; continue; fi
    sentinela; mede
    checa_nos
    m=$(avalia)
    [ -n "$m" ] && { say "falha sistemática: $m"; sobe_degrau "$m"; continue; }
    sleep 120; continue
  fi
  if [ -f "$T/round-$P.rc" ]; then
    checa_nos 0
    rc=$(cat "$T/round-$P.rc"); m=$(avalia); k=$(feitas)
    say "wifi_round terminou rc=$rc feitas=$k/$NSL"
    if [ "$rc" != 0 ]; then
      crash=$((crash + 1)); save; rm -f "$T/round-$P.rc"
      [ $crash -gt $MAX_CRASH ] && fim_alerta "wifi_round rc=$rc e mais de $MAX_CRASH quedas ($k/$NSL fatias)"
      say "wifi_round rc=$rc tratado como queda #$crash; limpo e retomo"; para; lanca; continue
    fi
    if [ -z "$m" ] && [ "$k" -ge "$NSL" ]; then
      if [ -f $B/rtt/rtt_rodada.sh ] && [ -f $B/pilotos/bin/rtt_handshake.py ]; then
        ( cd $B/rtt && bash rtt_rodada.sh "$OUT" $P $NOME $IPB.101 $IPB.102 $B/rtt $B/pilotos/bin/rtt_handshake.py 3 > rtt-$NOME-$P.log 2>&1 ); say "RTT rc=$?"
      fi
      echo "$(ts) $NOME capturado: $k/$NSL fatias, degrau ${LADDER[$idx]}, $inv invocações" > "$T/FIM-$P.txt"; say "FIM"
      # (12) 19/12 Douglas: pcaps e datasets finais zipados no Drive direto da VM; depois do md5 OK da rodada, pos_fim.sh
      # apaga só os pesados (pcap, CSVs intermediários); datasets finais e logs ficam para a cadeia da Linode
      DSN=$(grep -h '^DATASET_NAME=' "$NSCN" "$SCN_BASE" 2>/dev/null | head -1 | cut -d= -f2 | tr -d '"'); DSN=${DSN:-$NOME}
      say "FIM: backup no Drive ovhdrive:D3-100-FINAL/$P de $OUT e datasets $DSN (log /root/backup_drive.log)"
      nohup setsid bash /root/guarda/pos_fim.sh "ovhdrive:D3-100-FINAL/$P" "$OUT" $RUN/datasets-limpos/$DSN $RUN/datasets-sem-ruido/$DSN \
        > "$T/backup-final-$P.out" 2>&1 < /dev/null 9>&- &
      exit 0
    fi
    rm -f "$T/round-$P.rc"
    if [ -n "$m" ]; then sobe_degrau "$m"
    elif [ $inv_idx -ge $MAX_INV ]; then sobe_degrau "$MAX_INV invocações sem completar ($k/$NSL)"
    else para; lanca; fi
    continue
  fi
  # nada rodando e sem rc: primeira vez, ou caiu (reboot, kill)
  if [ $inv -gt 0 ]; then
    crash=$((crash + 1)); save; say "rodada não está viva e não terminou (queda #$crash); limpo e retomo"
    [ $crash -gt $MAX_CRASH ] && fim_alerta "mais de $MAX_CRASH quedas"
    inv_idx=$((inv_idx > 0 ? inv_idx - 1 : 0))
  fi
  para; lanca
done
