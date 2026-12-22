#!/bin/bash
# =====================================================================
# wifi_round.sh — RODADA Wi-Fi de UM cenário, a partir de UM arquivo de cenário.
#
#   wifi_round.sh <wifi/scenarios/NOME.env> <base_dir>
#
# Lê TODAS as variáveis de wifi/scenarios/NOME.env (PROTO, NNODES, SPAN, NSLICES, imagem,
# taxas, FLOOD_ROTULOS, SPLICE_SPECS, ...), grava-as no MANIFESTO do <base_dir> e roda, por
# cima do d2_wifi_full.sh, DUAS passagens do MESMO cenário (um protocolo só):
#
#   A) CONTENÇÃO  — meio normal; as janelas de inundação (FLOOD_ROTULOS) ficam RESERVADAS
#                   (o orquestrador registra o rótulo e não manda nada: SKIP_ROTULOS).
#   B) MEIO DESLIGADO — WIFI_MEDIUM=none; roda SÓ as janelas de inundação (ONLY_ROTULOS),
#                   na taxa do físico, sem o teto de ar do meio emulado.
#
# Depois chama wifi_finalize.sh, que faz padding -> emenda das janelas de inundação da
# passagem B no lugar das da passagem A (splice_windows.py, por SPLICE_SPECS) -> limpeza.
# Se FLOOD_ROTULOS vier vazio, roda só a passagem A e o dataset final é o dela (regressão P1).
#
# Retomada: cada passagem é um d2_wifi_full.sh com a sua própria pasta e seus próprios DONE;
# rode o mesmo comando de novo para refazer o que faltou. Avise no chat antes de lançar.
# =====================================================================
set -u
HERE=$(cd "$(dirname "$0")" && pwd); D2=$(dirname "$HERE"); REPO=$(dirname "$D2")
SCN=${1:?uso: wifi_round.sh <cenario.env> <base_dir>}; BASE=${2:?base_dir}
[ -f "$SCN" ] || { echo "ERRO: cenário não encontrado: $SCN"; exit 1; }
[ "$(id -u)" = 0 ] || { echo "ERRO: rode como root"; exit 1; }
mkdir -p "$BASE"; BASE=$(cd "$BASE" && pwd)
ts() { date -u '+%F %T'; }
say() { echo "$(ts) $*" | tee -a "$BASE/round.log"; }

# ---- carrega o cenário (export de tudo) ----
set -a; # shellcheck disable=SC1090
source "$SCN"; set +a
: "${PROTO:?o cenário precisa definir PROTO}"
NNODES=${NNODES:-3}; SPAN=${SPAN:?o cenário precisa definir SPAN}
NSLICES=${NSLICES:-$([ "$SPAN" -ge 24 ] && echo 12 || echo 4)}
JOBS="$PROTO:1-$NSLICES"

# ---- manifesto: TODAS as variáveis do cenário, resolvidas ----
{ echo "# rodada $(ts) UTC"; echo "# cenario=$SCN"; echo "# repo=$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null)";
  grep -vE '^\s*(#|$)' "$SCN"; echo "NSLICES=$NSLICES"; echo "JOBS=$JOBS"; } > "$BASE/SCENARIO.env"
say "### cenário $(basename "$SCN"): PROTO=$PROTO NNODES=$NNODES SPAN=${SPAN}h NSLICES=$NSLICES"
say "    FLOOD_ROTULOS='${FLOOD_ROTULOS:-}'  SPLICE_SPECS=$([ -n "${SPLICE_SPECS:-}" ] && echo sim || echo não)"

# ---- v6 (PLANO-V6 2.3 itens 3 e 5): guardas e sentinela; sem as variáveis, nada muda ----
# WMD_NL_RCVBUF: o kernel corta SO_RCVBUF em net.core.rmem_max SEM erro (o wmediumd-bigbuf loga ret=0).
# Na OVH o padrão é 212992 < 262144: a fatia rodaria com outro buffer que a Vultr (16 MB). Aborta antes.
if [ -n "${WMD_NL_RCVBUF:-}" ]; then
  rmax=$(sysctl -n net.core.rmem_max 2>/dev/null || echo 0)
  [ "$rmax" -ge "$WMD_NL_RCVBUF" ] || { say "ERRO: net.core.rmem_max=$rmax < WMD_NL_RCVBUF=$WMD_NL_RCVBUF (o kernel cortaria o buffer em silêncio). Ajuste: sysctl -w net.core.rmem_max=16777216"; exit 1; }
  [ -z "${WMEDIUMD_BIN:-}" ] || [ -x "$WMEDIUMD_BIN" ] || { say "ERRO: WMEDIUMD_BIN=$WMEDIUMD_BIN não existe/executável"; exit 1; }
  say "    WMD_NL_RCVBUF=$WMD_NL_RCVBUF (rmem_max=$rmax) WMEDIUMD_BIN=${WMEDIUMD_BIN:-padrão} md5=$(md5sum "${WMEDIUMD_BIN:-$(command -v wmediumd)}" 2>/dev/null | cut -c1-12)"
fi
# Sentinela de congelamento (sentinel_stall.sh): o aceite da fatia precisa dela com ACCEPT_STALL=1 ou
# WMD_NL_RCVBUF. Usa a que já estiver viva num stall.jsonl acima de <base> (ex.: a da fila em /root/runs/v6);
# senão sobe uma em <base>/stall.jsonl, vigiando este processo. STALL_SENTINEL=0 não sobe nenhuma.
live_stall() { local d=$BASE f
  while [ -n "$d" ] && [ "$d" != / ]; do
    f="$d/stall.jsonl"
    if [ -f "$f.lock" ] && ! flock -n "$f.lock" true 2>/dev/null; then echo "$f"; return 0; fi
    d=$(dirname "$d")
  done; return 1; }
if [ -z "${STALL_LOG:-}" ] && { [ "${ACCEPT_STALL:-0}" = 1 ] || [ -n "${WMD_NL_RCVBUF:-}" ]; }; then
  if STALL_LOG=$(live_stall); then
    say "    sentinela de congelamento já ativa: $STALL_LOG"
  elif [ "${STALL_SENTINEL:-1}" != 0 ]; then
    STALL_LOG="$BASE/stall.jsonl"
    nohup setsid bash "$HERE/sentinel_stall.sh" "$STALL_LOG" $$ > /dev/null 2>&1 < /dev/null &
    sleep 2; say "    sentinela de congelamento lançada: $STALL_LOG (vigia o pid $$)"
  else
    STALL_LOG=""; say "    AVISO: sem sentinela ativa e STALL_SENTINEL=0 — o aceite da fatia vai reprovar por falta dela"
  fi
  [ -n "$STALL_LOG" ] && export STALL_LOG
fi

run_pass() { # $1 = nome (main|flood)
  local pass=$1 out="$BASE/$1"
  say ">>> passagem $pass -> $out"
  JOBS="$JOBS" "$HERE/d2_wifi_full.sh" "$SPAN" "$NSLICES" "$out" 2>&1 | tee -a "$BASE/round.log"
  local rc=${PIPESTATUS[0]}
  [ "$rc" = 0 ] || { say "!!! passagem $pass terminou com rc=$rc"; return "$rc"; }
}

# ---- A) contenção ----
( if [ -n "${FLOOD_ROTULOS:-}" ]; then export SKIP_ROTULOS="$FLOOD_ROTULOS"; fi
  run_pass main ) || exit 1

# ---- B) meio desligado: UMA captura só, janelas de inundação back-to-back (sem fatiar) ----
# Decisão do Douglas (05/12): em vez de fatiar a passagem de inundação (que ou demora ~12h sequencial
# ou sobrepõe janelas no tempo e embaralha a emenda), roda-se UMA BSS em modo PILOT, meio desligado,
# em que o orquestrador dispara SÓ as janelas de inundação (ONLY_ROTULOS), uma após a outra, na ORDEM
# da campanha, cada uma pela sua duração (FLOOD_PILOT_MIN). Sem fatiar => sem sobreposição => a emenda
# casa a i-ésima janela reservada (contenção) com a i-ésima de inundação, por classe, sem ambiguidade.
# v6: folga entre janelas na captura compacta (chave pilot_gap_s da campanha; o orquestrador dorme
# esse tanto depois de cada janela em modo piloto). Grava/ajusta a chave e confere relendo o YAML.
set_pilot_gap() { # $1 = campanha  $2 = folga (s)
  if grep -q '^pilot_gap_s:' "$1"; then sed -i "s/^pilot_gap_s:.*/pilot_gap_s: $2/" "$1"; else printf 'pilot_gap_s: %s\n' "$2" >> "$1"; fi
  python3 - "$1" "$2" <<'PYG'
import sys, yaml
c = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
assert float(c.get("pilot_gap_s")) == float(sys.argv[2]) and isinstance(c.get("ataques"), list) and c["ataques"], "pilot_gap_s/ataques"
PYG
}
post_pass() { # $1 = nome: padding + corte por janela + fix de bordas (post_compact.sh); POST_COMPACT=0 desliga
  [ "${POST_COMPACT:-1}" = 0 ] && return 0
  local rc=0; "$HERE/post_compact.sh" "$BASE" "$PROTO" "$1" > /dev/null || rc=$?
  # rc 2 = base anterior à v6 (sem pilot_gap_s): o post_compact recusou e não mexeu em nada
  [ $rc = 2 ] && { say "    AVISO: passagem $1 é de base anterior à v6; pós-processamento v6 não aplicado (base intacta)"; return 0; }
  [ $rc = 0 ] || { say "!!! pós-processamento da passagem $1 falhou"; return 1; }
}
compact_capture() { # $1 = nome (flood|recap)  $2 = meio  $3 = regex de rótulos
  local name=$1 medium=$2 rots=$3 out="$BASE/$1/$PROTO"; mkdir -p "$out/capture"
  export IPB=$([ "$PROTO" = xrce ] && echo 10.0.0 || echo 10.0.1)
  # mesmos padrões que o d2_wifi_full.sh exporta para as fatias da contenção
  export BASE_CAMPAIGN_DIR=${BASE_CAMPAIGN_DIR:-$REPO/configs/frozen}
  export ZENOH_UDP=${ZENOH_UDP:-0} DHCP=${DHCP:-1} WIFI_RTT_MS=${WIFI_RTT_MS:-0.33}
  # v6: FLOOD_RTT_MS vale SÓ na passagem de inundação (meio desligado); FLOOD_GAP_S (padrão 20 s) em toda compacta
  local rtt=$WIFI_RTT_MS gap=${FLOOD_GAP_S:-20}
  [ "$name" = flood ] && [ -n "${FLOOD_RTT_MS:-}" ] && rtt=$FLOOD_RTT_MS
  [ -f "$out/DONE" ] && { say ">>> passagem $name já feita ($out/DONE)"; post_pass "$name"; return; }
  # campanha COMPLETA (todas as janelas, SLICE=1/1) p/ o ONLY_ROTULOS selecionar as da classe em ordem
  local full="$out/campaign-full.yaml"
  WIFI_RTT_MS="$rtt" FLOOD_GAP_S="$gap" SLICE=1/1 "$D2/gen_campaign_emu.sh" "$PROTO" "$(date -u '+%F %T')" "$SPAN" > "$out/genpath.txt" 2>>"$BASE/round.log"
  cp -f "$(tail -1 "$out/genpath.txt")" "$full" || { say "!!! não gerou a campanha completa ($name)"; return 1; }
  set_pilot_gap "$full" "$gap" >> "$BASE/round.log" 2>&1 || { say "!!! não consegui gravar pilot_gap_s=$gap em $full"; return 1; }
  say ">>> passagem $name (captura única PILOT, meio=$medium, rótulos=$rots, wifi_rtt_ms=$(sed -n 's/^wifi_rtt_ms: *//p' "$full"), folga=${gap}s) -> $out"
  WIFI_RTT_MS="$rtt" WIFI_MEDIUM="$medium" ONLY_ROTULOS="$rots" FLOOD_PASS=1 \
    PILOT=1 PILOT_MIN="${FLOOD_PILOT_MIN:-2}" \
    RUNDIR="$out" CAMPAIGN_FILE="$full" NO_PROCESS=1 \
    "$HERE/run_wifi.sh" "$PROTO" NOW "$SPAN" >> "$BASE/round.log" 2>&1 || { say "!!! captura $name falhou"; return 1; }
  [ -s "$out/capture/$PROTO.pcap" ] || { say "!!! captura $name sem pcap"; return 1; }
  local nlab=$(( $(wc -l < "$out/labels/labels-$PROTO-emu.csv" 2>/dev/null || echo 1) - 1 ))
  local want; want=$(grep -cE "rotulo: *($rots)\s*$" "$full")
  [ "$nlab" = "$want" ] || { say "!!! captura $name: $nlab rótulos, campanha tem $want janelas da classe"; return 1; }
  say "    $name ok: $nlab janelas; $(cat "$out/reassoc.log" 2>/dev/null)"
  date -u '+%F %T' > "$out/DONE"
  post_pass "$name"
}
if [ -n "${FLOOD_ROTULOS:-}" ]; then
  compact_capture flood none "$FLOOD_ROTULOS" || exit 1
fi
# reparo opcional (variável de ambiente, não do cenário): recaptura compacta em meio NORMAL
if [ -n "${RECAP_ROTULOS:-}" ]; then
  compact_capture recap "${WIFI_MEDIUM:-interference}" "$RECAP_ROTULOS" || exit 1
fi

# ---- finalização: padding -> emenda -> limpeza ----
say ">>> finalização"
"$HERE/wifi_finalize.sh" "$SCN" "$BASE" 2>&1 | tee -a "$BASE/round.log"
rc=${PIPESTATUS[0]}
say "### fim da rodada (finalize rc=$rc)"
exit "$rc"
