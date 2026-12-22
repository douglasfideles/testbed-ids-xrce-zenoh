#!/usr/bin/env bash
# =====================================================================
# Puxa os pcaps do Pi p/ o PC do pesquisador — NÃO-INTRUSIVO.
#
# - Copia SÓ arquivos JÁ FECHADOS (ignora o mais recente = o que o tcpdump
#   ainda está escrevendo), p/ nunca pegar um pcap pela metade.
# - rsync com --bwlimit (leitura devagar, não disputa I/O com a captura).
# - Origem = SSH do PC (.100), que é EXCLUÍDO do pcap → não contamina.
# - Só LÊ do Pi; nada é apagado lá (apague manualmente depois de conferir).
# - Analise os .pcap no PC (Wireshark/tshark). NUNCA processe no Pi.
#
# Uso:
#   ./pull-pcaps.sh                 # copia p/ ./pcaps-coletados/
#   ./pull-pcaps.sh /destino        # copia p/ /destino
# =====================================================================
set -eu
DEST="${1:-./pcaps-coletados}"
KEY="$HOME/.ssh/raspb4private"
REMOTE="dfidele@192.168.0.101"
SRC="/mnt/capture/pcaps"
mkdir -p "$DEST"

# arquivo ATIVO = o mais recente (não copiar)
ATIVO=$(ssh -n -i "$KEY" -o ConnectTimeout=6 "$REMOTE" \
  "ls -1t $SRC/*.pcap 2>/dev/null | head -1 | xargs -r basename" 2>/dev/null || true)
echo "Arquivo ativo (ignorado): ${ATIVO:-nenhum}"

# rsync throttled, excluindo o ativo; -z não (pcap já é binário denso)
rsync -av --bwlimit=20000 --progress \
  ${ATIVO:+--exclude="$ATIVO"} \
  -e "ssh -i $KEY -o ConnectTimeout=6" \
  "$REMOTE:$SRC/"'*.pcap' "$DEST/" 2>/dev/null || true

echo "---"
echo "Coletados em: $DEST"
ls -lh "$DEST"/*.pcap 2>/dev/null | tail -5
echo "Dica: abra no Wireshark, ou resumo rápido: capinfos $DEST/*.pcap"
