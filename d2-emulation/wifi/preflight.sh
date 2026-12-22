#!/bin/bash
# =====================================================================
# preflight.sh — confere, por CHECKSUM e inspeção, que esta VM está pronta para a rodada de um
# cenário e IDÊNTICA à outra VM, ANTES de qualquer captura longa.
#
#   preflight.sh <wifi/scenarios/NOME.env>
#
# Imprime uma lista: md5 dos scripts do modelo (compare entre as duas VMs), imagens Docker e seus
# IDs, os binários de ataque dentro da imagem do atacante, a campanha do cenário com a contagem de
# janelas e o casamento de FLOOD_ROTULOS, os programas de espelho e o disco livre.
# Sai 0 se tudo essencial está presente; !=0 se falta algo. NÃO captura nada.
# =====================================================================
set -u
HERE=$(cd "$(dirname "$0")" && pwd); D2=$(dirname "$HERE"); REPO=$(dirname "$D2")
SCN=${1:?uso: preflight.sh <cenario.env>}
[ -f "$SCN" ] || { echo "ERRO: cenário não encontrado: $SCN"; exit 1; }
# ---- v6 (PLANO-V6 2.5/2.7, frente c6): cenário em .../scenarios/v6/ ou PREFLIGHT_V6=1 liga as
# conferências da v6 (bloco "-- v6 --" mais abaixo); PREFLIGHT_V6=0 desliga. Fora disso nada muda.
#   PREFLIGHT_CONGELADO=1   marcador <Pn> pendente no cenário reprova (Fase 4); sem ela, só avisa (pilotos)
#   PREFLIGHT_LOCAL=1       teste fora da VM (WSL): o que depende do host (docker, hwsim, wmediumd,
#                           rmem_max, contêineres) vira AVISO em vez de FALTA
#   PREFLIGHT_BASE=<dir>    onde vão as capturas (/root/runs/v6): o disco livre é medido lá
#   PREFLIGHT_ALLOW_CONTAINERS=1  contêiner rodando vira AVISO (D7: o padrão é exigir host sem contêiner)
V6=0
[ "$(basename "$(dirname "$(readlink -f "$SCN")")")" = v6 ] && V6=1
case "${PREFLIGHT_V6:-}" in 1) V6=1;; 0) V6=0;; esac
if [ "$V6" = 1 ]; then
  # marcador de piloto fora de comentário quebraria o source ('<' é redireção no bash): pare antes
  if grep -nE '^[[:space:]]*[^#[:space:]].*<P[0-9]' "$SCN"; then
    echo "ERRO: marcador <Pn> fora de comentário em $SCN (linhas acima). Deixe o valor provisório e o marcador numa linha '#'."
    exit 1
  fi
  bash -n "$SCN" 2>&1 || { echo "ERRO: o cenário não passa no bash -n: $SCN"; exit 1; }
fi
set -a; source "$SCN"; set +a
P=${PROTO:?}; NNODES=${NNODES:-3}; SPAN=${SPAN:?}
BASE_CAMPAIGN_DIR=${BASE_CAMPAIGN_DIR:-$REPO/configs/frozen}
BASE_CAMPAIGN_KIND=${BASE_CAMPAIGN_KIND:-$([ "$SPAN" -ge 24 ] && echo 36h-classic || echo 12h-proto)}
fails=0
ok()   { printf '  \033[32mOK  \033[0m %s\n' "$*"; }
bad()  { printf '  \033[31mFALTA\033[0m %s\n' "$*"; fails=$((fails + 1)); }
warn() { printf '  \033[33mAVISO\033[0m %s\n' "$*"; }
have_docker() { command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; }

echo "=== preflight: $(basename "$SCN")  (PROTO=$P NNODES=$NNODES SPAN=${SPAN}h $BASE_CAMPAIGN_KIND) ==="
echo "host=$(hostname)  repo=$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo '?')  data=$(date -u '+%F %T')Z"

echo "-- md5 dos scripts do modelo (iguais nas duas VMs) --"
for rel in d2-emulation/wifi/topo_wifi.py d2-emulation/wifi/run_wifi.sh \
           d2-emulation/wifi/accept_slice.sh d2-emulation/wifi/d2_wifi_full.sh \
           d2-emulation/wifi/wifi_round.sh d2-emulation/wifi/wifi_finalize.sh \
           d2-emulation/wifi/discpoison_prober.py d2-emulation/images/attacker/orchestrator_emu.py \
           d2-emulation/gen_campaign_emu.sh d2-emulation/process_emu.sh d2-emulation/merge_slices.py \
           processing/label_flows.py processing/splice_windows.py processing/clean_dataset.py \
           d2-emulation/wifi/v4/linode/concat_recap.py; do
  f="$REPO/$rel"
  if [ -f "$f" ]; then printf '    %s  %s\n' "$(md5sum "$f" | cut -c1-12)" "$rel"
  else bad "script ausente: $rel"; fi
done

echo "-- sintaxe --"
for py in d2-emulation/wifi/topo_wifi.py d2-emulation/wifi/discpoison_prober.py \
          d2-emulation/images/attacker/orchestrator_emu.py d2-emulation/merge_slices.py \
          processing/label_flows.py processing/splice_windows.py d2-emulation/wifi/v4/linode/concat_recap.py; do
  python3 -m py_compile "$REPO/$py" 2>/dev/null && ok "py_compile $py" || bad "py_compile $py"
done
for sh in d2-emulation/wifi/wifi_round.sh d2-emulation/wifi/wifi_finalize.sh \
          d2-emulation/wifi/preflight.sh d2-emulation/wifi/d2_wifi_full.sh \
          d2-emulation/wifi/run_wifi.sh d2-emulation/wifi/accept_slice.sh; do
  bash -n "$REPO/$sh" 2>/dev/null && ok "bash -n $sh" || bad "bash -n $sh"
done

echo "-- imagens Docker --"
imgs=("d2/broker_${P}_wifi")
[ "$P" = xrce ] && imgs+=("d2/node_xrce") || imgs+=("d2/node_zenohpico")
imgs+=("${ATTACKER_IMAGE:-d2/attacker}" "d2/analysis")
[ "$P" = zenoh ] && imgs+=("eclipse/zenoh:1.10.1")
if have_docker; then
  for im in "${imgs[@]}"; do
    id=$(docker image inspect --format '{{.Id}}' "$im" 2>/dev/null | cut -c8-19)
    [ -n "$id" ] && ok "imagem $im ($id)" || bad "imagem Docker ausente: $im"
  done
  echo "-- binários de ataque na imagem do atacante (${ATTACKER_IMAGE:-d2/attacker}) --"
  bins=$(docker run --rm --entrypoint sh "${ATTACKER_IMAGE:-d2/attacker}" -c 'ls /opt/bin 2>/dev/null' 2>/dev/null)
  nb=$(echo "$bins" | grep -c . 2>/dev/null)
  if [ "${nb:-0}" -ge 13 ]; then ok "/opt/bin tem $nb binários"; echo "$bins" | sed 's/^/      /'
  else bad "/opt/bin tem ${nb:-0} binários (esperado >=13)"; [ -n "$bins" ] && echo "$bins" | sed 's/^/      /'; fi
else
  warn "docker indisponível aqui — pule esta seção na VM é erro; localmente é esperado"
fi

echo "-- campanha congelada do cenário --"
camp="$BASE_CAMPAIGN_DIR/campanha-$P-$BASE_CAMPAIGN_KIND.yaml"
if [ -f "$camp" ]; then
  nwin=$(grep -cE '^\s*-\s*(inicio|rotulo):' "$camp"); nwin=$(grep -cE 'rotulo:' "$camp")
  ok "campanha $camp ($nwin janelas)"
  if [ -n "${FLOOD_ROTULOS:-}" ]; then
    if grep -ohE 'rotulo:\s*\S+' "$camp" | awk '{print $2}' | grep -qE "^($FLOOD_ROTULOS)$"; then
      nfl=$(grep -ohE 'rotulo:\s*\S+' "$camp" | awk '{print $2}' | grep -cE "^($FLOOD_ROTULOS)$")
      ok "FLOOD_ROTULOS casa $nfl janela(s) na campanha"
    else bad "FLOOD_ROTULOS='$FLOOD_ROTULOS' não casa nenhuma janela em $camp"; fi
  fi
  if [ -n "${SPLICE_SPECS:-}" ]; then
    while IFS='|' read -r tipo rotulo rjan _; do
      [ -n "$tipo" ] || continue
      if [ -n "$rjan" ] && ! grep -qE "rotulo:\s*$rjan\b" "$camp"; then bad "SPLICE_SPECS: rotulo_janela '$rjan' ausente na campanha"
      else ok "SPLICE_SPECS $rotulo (janela ${rjan:-por tipo $tipo}) presente"; fi
    done <<< "$SPLICE_SPECS"
  fi
else bad "campanha ausente: $camp (gere com ONLY_PROTO=1 gen_campaign_3d.py)"; fi

echo "-- programas de espelho (contagem de pacotes do broker) --"
for mir in d2-emulation/images/node_xrce/mirror_xrce.c; do
  [ -f "$REPO/$mir" ] && ok "fonte $mir" || warn "fonte de espelho ausente: $mir (confira a imagem)"
done

# ---- v6 fase 2 (B12, 11/12/2026): traços dos nós. O topo_wifi.py monta TRACES/node<k>.csv em
# /trace.csv de cada nó (k = (i-1)%4+1). Se o arquivo falta no host, o Docker CRIA um DIRETÓRIO
# vazio no lugar e o nó sobe sem traço (na OVH o mirror_xrce saiu calado). Por isso os quatro
# node1..node4.csv têm de ser ARQUIVOS regulares, não vazios. Vale para todo cenário (v6 ou não).
echo "-- traços dos nós (firmware/traces_edge-iiotset) --"
trdir=${TRACES:-$REPO/firmware/traces_edge-iiotset}
if [ ! -d "$trdir" ]; then
  bad "diretório de traços ausente: $trdir (sincronize firmware/traces_edge-iiotset; sem ele o Docker cria diretórios vazios e o nó sobe sem traço)"
else
  for k in 1 2 3 4; do
    t="$trdir/node$k.csv"
    if [ -d "$t" ]; then
      bad "$t é DIRETÓRIO, não arquivo (o Docker o criou porque o .csv faltava no bind-mount): apague o diretório vazio e copie o node$k.csv verdadeiro"
    elif [ ! -e "$t" ]; then
      bad "$t ausente (o Docker criaria um diretório vazio no lugar e o nó subiria sem traço)"
    elif [ ! -f "$t" ]; then
      bad "$t existe mas não é arquivo regular"
    elif [ ! -s "$t" ]; then
      bad "$t é arquivo VAZIO (0 bytes)"
    else
      ok "traço node$k.csv é arquivo ($(wc -l < "$t") linhas, $(md5sum "$t" | cut -c1-12))"
    fi
  done
fi

# ---- v6 fase 2 (B12): estado do host que NÃO persiste reboot (ver docs/v6/PROVISIONAMENTO.md seção 7)
#  * Vultr: net.core.rmem_max=16777216 está só em tempo de execução (nada em /etc/sysctl.d). Se a
#    Vultr reiniciar, volta a 212992; o WMD_NL_RCVBUF=262144 seria cortado e o wifi_round.sh aborta
#    (o bloco v6 abaixo reprova por rmem_max). Reaplicar: sysctl -w net.core.rmem_max=16777216.
#  * OVH: NÃO pode reiniciar. O próximo boot entra no kernel 6.8.0-155 (o P0 e a sanidade foram
#    medidos no 6.8.0-106) e o hwsim para; o kernel em uso vai impresso no bloco v6 (uname -r).

if [ "$V6" = 1 ]; then
  hostbad() { if [ "${PREFLIGHT_LOCAL:-0}" = 1 ]; then warn "(local) $*"; else bad "$*"; fi; }
  IPB6=$([ "$P" = xrce ] && echo 10.0.0 || echo 10.0.1)
  echo "-- v6: cenário $(md5sum "$SCN" | cut -d' ' -f1)  $SCN --"
  printf '    %s\n' "DATASET_NAME=${DATASET_NAME:-} PROTO=$P NNODES=$NNODES SPAN=$SPAN NSLICES=${NSLICES:-}" \
    "BROKER_WIRED=${BROKER_WIRED:-} ZENOH_UDP=${ZENOH_UDP:-} BROKER_IP2_OCT=${BROKER_IP2_OCT:-} DHCP=${DHCP:-} REASSOC=${REASSOC:-}" \
    "WIFI_RTT_MS=${WIFI_RTT_MS:-} FLOOD_RTT_MS=${FLOOD_RTT_MS:-} FLOOD_GAP_S=${FLOOD_GAP_S:-} DOS_RTT_JITTER_MS=${DOS_RTT_JITTER_MS:-} DOS_RTT_DIST=${DOS_RTT_DIST:-} DOS_DELAY_CURVE=${DOS_DELAY_CURVE:-}" \
    "WMEDIUMD_BIN=${WMEDIUMD_BIN:-} WMD_NL_RCVBUF=${WMD_NL_RCVBUF:-} ACCEPT_STALL=${ACCEPT_STALL:-} ACCEPT_SILENCE=${ACCEPT_SILENCE:-} KEEP_VPCAP=${KEEP_VPCAP:-}" \
    "FLOOD_ROTULOS='${FLOOD_ROTULOS:-}' ATTACKER_IMAGE=${ATTACKER_IMAGE:-} DISCPOISON_NO_RESPONDER=${DISCPOISON_NO_RESPONDER:-}"

  # (1) marcadores de piloto ainda não congelados
  pend=$(grep -oE '<P[0-9]+>' "$SCN" | sort -u | tr '\n' ' ')
  if [ -z "$pend" ]; then ok "nenhum marcador <Pn> pendente (cenário congelado)"
  elif [ "${PREFLIGHT_CONGELADO:-0}" = 1 ]; then bad "cenário NÃO congelado: marcadores pendentes $pend(PREFLIGHT_CONGELADO=1)"
  else warn "marcadores de piloto pendentes: $pend— valores provisórios; congelar na Fase 3"; fi

  # (2) coerência do cenário
  if [[ "${DATASET_NAME:-}" =~ -v6(\.[0-9]+)?$ ]]; then ok "DATASET_NAME=$DATASET_NAME (pasta nova; a v5 não é tocada)"
  else bad "DATASET_NAME='${DATASET_NAME:-}' não termina em -v6: gravaria em cima de um dataset antigo"; fi
  [ "${ATTACKER_IMAGE:-}" = d2/attacker:v6 ] && ok "ATTACKER_IMAGE=d2/attacker:v6" \
    || warn "ATTACKER_IMAGE=${ATTACKER_IMAGE:-d2/attacker} (o plano usa d2/attacker:v6)"
  if [ -n "${FLOOD_ROTULOS:-}" ] && [ -z "${SPLICE_SPECS:-}" ]; then
    bad "FLOOD_ROTULOS sem SPLICE_SPECS: as janelas reservadas ficariam vazias no dataset final"
  elif [ -z "${FLOOD_ROTULOS:-}" ] && [ -n "${SPLICE_SPECS:-}" ]; then
    bad "SPLICE_SPECS sem FLOOD_ROTULOS: não há passagem de inundação para emendar"
  elif [ -n "${FLOOD_ROTULOS:-}" ]; then
    while IFS='|' read -r tipo rotulo rjan _; do
      [ -n "$tipo" ] && [ -n "$rjan" ] || continue
      echo "$rjan" | grep -qE "^($FLOOD_ROTULOS)$" && ok "SPLICE_SPECS $rotulo: janela $rjan está em FLOOD_ROTULOS" \
        || bad "SPLICE_SPECS $rotulo: janela $rjan não casa FLOOD_ROTULOS='$FLOOD_ROTULOS'"
    done <<< "$SPLICE_SPECS"
  else ok "sem passagem de inundação (FLOOD_ROTULOS e SPLICE_SPECS vazios: tudo in-band)"; fi
  [ -n "${FLOOD_RTT_MS:-}" ] && [ -z "${FLOOD_ROTULOS:-}" ] && warn "FLOOD_RTT_MS=$FLOOD_RTT_MS sem FLOOD_ROTULOS: não tem efeito"
  [ "$P" = xrce ] && [ -n "${DOS_RTT_JITTER_MS:-}${DOS_RTT_DIST:-}${DOS_DELAY_CURVE:-}" ] && \
    warn "DOS_RTT_*/DOS_DELAY_CURVE num cenário XRCE: valem para todo dos_flood (o plano só os usa no Zenoh)"
  if [ "${BROKER_WIRED:-}" = 1 ]; then
    grep -q 'BROKER_WIRED' "$HERE/topo_wifi.py" && ok "topo_wifi.py implementa BROKER_WIRED" \
      || bad "BROKER_WIRED=1, mas o topo_wifi.py deste host não implementa (código antigo?)"
  fi
  if [ -n "${DISCPOISON_NO_RESPONDER:-}" ] && [ "$DISCPOISON_NO_RESPONDER" != 0 ]; then
    grep -q DISCPOISON_NO_RESPONDER "$HERE/topo_wifi.py" && grep -q DISCPOISON_NO_RESPONDER "$D2/images/attacker/orchestrator_emu.py" \
      && ok "DISCPOISON_NO_RESPONDER suportado (topo_wifi.py e orquestrador)" \
      || bad "DISCPOISON_NO_RESPONDER=1, mas topo_wifi.py/orquestrador não o implementam"
  fi

  # (3) md5 e sintaxe do código que só a v6 usa (os do modelo estão na lista do início)
  echo "    md5 do código v6:"
  for rel in d2-emulation/wifi/post_compact.sh d2-emulation/wifi/recap_extra.sh d2-emulation/wifi/reextract_split.sh \
             d2-emulation/wifi/sentinel_stall.sh d2-emulation/wifi/diag/stall.py d2-emulation/wifi/diag/silence2.py \
             d2-emulation/wifi/diag/accept_v6.py d2-emulation/wifi/diag/manifest_v6.py \
             d2-emulation/images/attacker/Dockerfile.v6 processing/pad_frames.py processing/relabel_mitm.py \
             processing/fix_flood_labels.py processing/split_pcap_windows.py processing/verify_v6.py; do
    f="$REPO/$rel"
    if [ ! -f "$f" ]; then bad "script v6 ausente: $rel"; continue; fi
    printf '    %s  %s\n' "$(md5sum "$f" | cut -c1-12)" "$rel"
    case "$rel" in
      *.py) python3 -m py_compile "$f" 2>/dev/null || bad "py_compile $rel";;
      *.sh) bash -n "$f" 2>/dev/null || bad "bash -n $rel";;
    esac
  done
  # impressão digital única (código do modelo + v6 + cenário) para comparar os hosts numa linha só
  fp=$(cd "$REPO" && for rel in d2-emulation/wifi/topo_wifi.py d2-emulation/wifi/run_wifi.sh d2-emulation/wifi/accept_slice.sh \
         d2-emulation/wifi/d2_wifi_full.sh d2-emulation/wifi/wifi_round.sh d2-emulation/wifi/wifi_finalize.sh \
         d2-emulation/wifi/preflight.sh d2-emulation/wifi/discpoison_prober.py d2-emulation/images/attacker/orchestrator_emu.py \
         d2-emulation/gen_campaign_emu.sh d2-emulation/process_emu.sh d2-emulation/merge_slices.py \
         processing/label_flows.py processing/splice_windows.py processing/clean_dataset.py \
         d2-emulation/wifi/post_compact.sh d2-emulation/wifi/recap_extra.sh d2-emulation/wifi/reextract_split.sh \
         d2-emulation/wifi/sentinel_stall.sh d2-emulation/wifi/diag/stall.py d2-emulation/wifi/diag/silence2.py \
         d2-emulation/wifi/diag/accept_v6.py d2-emulation/wifi/diag/manifest_v6.py d2-emulation/images/attacker/Dockerfile.v6 \
         processing/pad_frames.py processing/relabel_mitm.py processing/fix_flood_labels.py \
         processing/split_pcap_windows.py processing/verify_v6.py; do md5sum "$rel" 2>/dev/null || echo "AUSENTE $rel"; done \
       | md5sum | cut -c1-12)
  echo "    impressão digital do código (29 arquivos): $fp   cenário: $(md5sum "$SCN" | cut -c1-12)"

  # (4) campanha gerada de fato com as variáveis do cenário (SLICE=1/1, num diretório temporário)
  tmpc=$(mktemp -d)
  if IPB=$IPB6 RUNDIR="$tmpc" SLICE=1/1 BASE_CAMPAIGN_DIR="$BASE_CAMPAIGN_DIR" BASE_CAMPAIGN_KIND="$BASE_CAMPAIGN_KIND" bash "$D2/gen_campaign_emu.sh" "$P" "$(date -u '+%F %T')" "$SPAN" > "$tmpc/out.txt" 2> "$tmpc/err.txt" \
     && [ -s "$tmpc/campaigns/campaign-$P-emu.yaml" ]; then
    gc="$tmpc/campaigns/campaign-$P-emu.yaml"
    ngen=$(grep -cE 'rotulo:' "$gc"); nbase=$( [ -f "$camp" ] && grep -cE 'rotulo:' "$camp" || echo '?')
    [ "$ngen" = "$nbase" ] && ok "gen_campaign_emu.sh gerou $ngen janelas (= campanha congelada)" \
      || bad "gen_campaign_emu.sh gerou $ngen janelas, campanha congelada tem $nbase"
    echo "      chaves: $(grep -E '^(wifi_rtt_ms|wifi_rtt_jitter_ms|wifi_rtt_dist|dos_delay_curve|pilot_gap_s):' "$gc" | tr '\n' ' ')"
    echo "      janelas por rótulo: $(grep -ohE 'rotulo:\s*\S+' "$gc" | awk '{print $2}' | sort | uniq -c | awk '{printf "%s=%s ", $2, $1}')"
  else
    bad "gen_campaign_emu.sh falhou com as variáveis do cenário: $(tail -3 "$tmpc/err.txt" 2>/dev/null | tr '\n' ' ')"
  fi
  rm -rf "$tmpc"

  # (5) host de captura
  vend=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null)
  if echo "$vend" | grep -qiE "${PREFLIGHT_DENY_VENDOR:-linode}"; then
    bad "host '$vend' ($(hostname)) é de ANÁLISE: nenhuma captura v6 aqui (congelamento de 100-500 ms)"
  else ok "fornecedor do host: ${vend:-?} ($(hostname); $(uname -r))"; fi
  if [ -d /sys/module/mac80211_hwsim ] || modinfo mac80211_hwsim > /dev/null 2>&1; then ok "mac80211_hwsim disponível"
  else hostbad "mac80211_hwsim ausente (OVH: linux-modules-extra-\$(uname -r); PLANO-V6 2.5)"; fi
  if [ -n "${WMEDIUMD_BIN:-}" ]; then
    [ -x "$WMEDIUMD_BIN" ] && ok "WMEDIUMD_BIN $WMEDIUMD_BIN ($(md5sum "$WMEDIUMD_BIN" | cut -c1-12))" \
      || hostbad "WMEDIUMD_BIN=$WMEDIUMD_BIN não existe/executável (compilar o wmediumd-bigbuf)"
  fi
  if [ -n "${WMD_NL_RCVBUF:-}" ]; then
    rmax=$(sysctl -n net.core.rmem_max 2>/dev/null || echo 0)
    [ "${rmax:-0}" -ge "$WMD_NL_RCVBUF" ] && ok "net.core.rmem_max=$rmax >= WMD_NL_RCVBUF=$WMD_NL_RCVBUF" \
      || hostbad "net.core.rmem_max=$rmax < WMD_NL_RCVBUF=$WMD_NL_RCVBUF (o kernel corta o buffer em silêncio; sysctl -w net.core.rmem_max=16777216)"
  fi
  if [ "${ACCEPT_SILENCE:-0}" = 1 ] && ! python3 -c 'import dpkt' 2>/dev/null; then
    if have_docker && docker image inspect "${SIL_IMAGE:-d2/analysis}" > /dev/null 2>&1; then ok "silence2.py via contêiner ${SIL_IMAGE:-d2/analysis}"
    else hostbad "ACCEPT_SILENCE=1 sem dpkt no host e sem a imagem ${SIL_IMAGE:-d2/analysis}"; fi
  fi
  if have_docker; then
    want=$(md5sum "$D2/images/attacker/orchestrator_emu.py" | cut -d' ' -f1)
    got=""   # só roda se a imagem existir aqui (sem isso o docker tentaria baixar do Docker Hub)
    docker image inspect "${ATTACKER_IMAGE:-d2/attacker}" > /dev/null 2>&1 && \
      got=$(docker run --rm --network none --entrypoint md5sum "${ATTACKER_IMAGE:-d2/attacker}" /opt/orchestrator_emu.py 2>/dev/null | cut -d' ' -f1)
    [ -n "$got" ] && [ "$got" = "$want" ] && ok "orquestrador dentro de ${ATTACKER_IMAGE:-d2/attacker} = o local (${want:0:12})" \
      || bad "orquestrador dentro de ${ATTACKER_IMAGE:-d2/attacker} (${got:0:12}) != local (${want:0:12}): reconstruir/copiar a imagem"
    run=$(docker ps --format '{{.Names}} ({{.Image}}, {{.Status}})')
    if [ -z "$run" ]; then ok "nenhum contêiner rodando (D7)"
    elif [ "${PREFLIGHT_ALLOW_CONTAINERS:-0}" = 1 ]; then warn "contêineres rodando: $(echo "$run" | tr '\n' ';')"
    else bad "contêineres rodando no host de captura (D7; não pare o que não é seu): $(echo "$run" | tr '\n' ';')"; fi
  else
    hostbad "docker indisponível (na OVH rode o preflight com sudo)"
  fi
fi

echo "-- disco livre --"
dfp=${PREFLIGHT_BASE:-$REPO}; while [ ! -e "$dfp" ] && [ "$dfp" != / ]; do dfp=$(dirname "$dfp"); done
avail_gb=$(df -BG --output=avail "$dfp" 2>/dev/null | tail -1 | tr -dc '0-9')
need=$([ "$SPAN" -ge 24 ] && echo 60 || echo 20)
# v6: o NetSecBed Zenoh (SPAN=12) é o maior pcap da v6 (~13 GB x 3 cópias); PLANO-V6 §5 exige >= 60 GB
[ "$V6" = 1 ] && need=60
if [ "${avail_gb:-0}" -ge "$need" ]; then ok "disco livre ${avail_gb}GB (>= ${need}GB)"
else bad "disco livre ${avail_gb:-?}GB < ${need}GB recomendados para SPAN=${SPAN}h"; fi

echo "=== preflight: $([ $fails -eq 0 ] && echo 'PRONTO' || echo "$fails item(ns) FALTANDO") ==="
exit "$fails"
