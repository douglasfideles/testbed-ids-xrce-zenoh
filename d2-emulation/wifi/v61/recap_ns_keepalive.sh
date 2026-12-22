#!/bin/bash
# =====================================================================
# recap_ns_keepalive.sh — v6.1, PÓS-HOC (docs/v6/ADENDO-v6.1.md, seção 6).
#
# Refaz a passagem de inundação do NetSecBed Zenoh (as 4 classes, meio desligado, mesma ordem da
# campanha) com UMA mudança, attack_keepalive 4509 -> 3315 kbit, e gera o NetSecBed-wifi-v6.1:
# a rodada aceita (/root/runs/v6/ns-zenoh) com as janelas do Keepalive trocadas pelas da recaptura.
#
#   recap_ns_keepalive.sh [capture|finalize|all]      (na Vultr, como root, com a fila terminada)
#
# Não altera nenhum arquivo congelado nem a base da rodada aceita:
#   - a base nova (/root/runs/v6/ns-zenoh-v61) aponta para main/ e flood/ da rodada aceita por
#     link simbólico; a finalização só lê essas duas pastas (o data-pad delas já existe);
#   - a captura usa o compact_capture do wifi_round.sh congelado, numa cópia gerada aqui sem a
#     passagem de contenção, sem a passagem flood e sem a finalização (conferida por contagem
#     exata dos trechos retirados);
#   - a finalização é o wifi_finalize.sh congelado com o cenário v61 (fonte do Keepalive = recap).
# =====================================================================
set -u
REPO=${REPO:-/root/testbed-d2wifi}; W=$REPO/d2-emulation/wifi; V=$W/v61
OLD=${OLD:-/root/runs/v6/ns-zenoh}; BASE=${BASE:-/root/runs/v6/ns-zenoh-v61}
SCN=${SCN:-$V/nsv6-zenoh-v61.env}
STEP=${1:-all}
say() { echo "$(date -u '+%F %T') [v61-keepalive] $*"; }
[ "$(id -u)" = 0 ] || { echo "ERRO: rode como root"; exit 1; }
cd "$REPO" || exit 1
[ -f "$SCN" ] || { echo "ERRO: falta o cenário $SCN"; exit 1; }
if pgrep -f 'fila-vultr.sh|d2_wifi_full.sh|run_wifi.sh|wifi_round.sh' > /dev/null; then
  echo "ERRO: há captura ou fila rodando neste host; não começo"; exit 1
fi
for f in "$OLD/main/zenoh/slice4/DONE" "$OLD/flood/zenoh/POST_OK" "$OLD/flood/zenoh/fix/flood-Zenoh-FragBomb.csv"; do
  [ -e "$f" ] || { echo "ERRO: a rodada aceita não está completa: falta $f"; exit 1; }
done
mkdir -p "$BASE" || exit 1
[ -e "$BASE/main" ]  || ln -s "$OLD/main"  "$BASE/main"
[ -e "$BASE/flood" ] || ln -s "$OLD/flood" "$BASE/flood"
{ echo "# $(date -u '+%F %T') UTC  $(hostname)  $(uname -r)"
  md5sum "$W/wifi_round.sh" "$W/wifi_finalize.sh" "$W/post_compact.sh" "$W/run_wifi.sh" "$W/topo_wifi.py" \
         "$W/scenarios/v6/nsv6-zenoh.env" "$SCN" "$REPO/docs/v6/PREREG.md"; } >> "$BASE/codigo-v61.md5"

if [ "$STEP" = capture ] || [ "$STEP" = all ]; then
  python3 - "$W/wifi_round.sh" "$BASE/wifi_round.recap.sh" "$W" <<'PY' || { echo "ERRO: não gerei o wifi_round.recap.sh"; exit 1; }
import sys
src, dst, here = sys.argv[1:4]
s = open(src, encoding="utf-8").read()
def cut(s, a, b=""):
    assert s.count(a) == 1, ("trecho não é único no wifi_round.sh congelado", a[:60], s.count(a))
    return s.replace(a, b)
s = cut(s, 'HERE=$(cd "$(dirname "$0")" && pwd)', 'HERE=%s' % here)
s = cut(s, '( if [ -n "${FLOOD_ROTULOS:-}" ]; then export SKIP_ROTULOS="$FLOOD_ROTULOS"; fi\n  run_pass main ) || exit 1\n')
s = cut(s, 'if [ -n "${FLOOD_ROTULOS:-}" ]; then\n  compact_capture flood none "$FLOOD_ROTULOS" || exit 1\nfi\n')
i = s.index('# ---- finalização: padding -> emenda -> limpeza ----')
s = s[:i] + 'say "### fim da recaptura v6.1 (sem finalização aqui)"\nexit 0\n'
assert 'compact_capture recap "${WIFI_MEDIUM:-interference}" "$RECAP_ROTULOS" || exit 1' in s
open(dst, "w", encoding="utf-8", newline="\n").write(s)
PY
  ROTS=$( set -a; source "$SCN"; set +a; echo "${FLOOD_ROTULOS:-}" )
  [ -n "$ROTS" ] || { echo "ERRO: FLOOD_ROTULOS vazio no cenário"; exit 1; }
  say "captura: recap, meio=none, rótulos=$ROTS -> $BASE/recap/zenoh"
  RECAP_ROTULOS="$ROTS" WIFI_MEDIUM=none bash "$BASE/wifi_round.recap.sh" "$SCN" "$BASE"
  rc=$?; say "captura fim rc=$rc"
  [ $rc = 0 ] && [ -f "$BASE/recap/zenoh/POST_OK" ] && [ -s "$BASE/recap/zenoh/fix/flood-Zenoh-Keepalive.csv" ] \
    || { say "!!! recaptura incompleta (rc=$rc); não finalizo"; exit 1; }
fi

if [ "$STEP" = finalize ] || [ "$STEP" = all ]; then
  say "finalização -> datasets-{limpos,sem-ruido}/NetSecBed-wifi-v6.1"
  bash "$W/wifi_finalize.sh" "$SCN" "$BASE"
  rc=$?; say "finalize fim rc=$rc"
  exit $rc
fi
