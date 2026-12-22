#!/bin/bash
# Para uma rodada D3-100 em curso e limpa a emulação (máquina dedicada; nunca mn -c).
# Uso (root): para_d3100.sh <wifi_dir> <run_dir> <log_da_fila> <motivo>
# Guarda o run_dir como <run_dir>.rej-<data> para comparação; não apaga dados.
W=$1; RUN=$2; LOG=$3; MOT=$4
pids=$(pgrep -f '[f]ila_d3100\.sh|[w]ifi_round\.sh|[d]2_wifi_full\.sh|[r]un_wifi\.sh|[s]entinel_stall\.sh|[v]ps_stats\.sh|[l]wip_rst\.py' | grep -vx "$$")
[ -n "$pids" ] && kill $pids 2>/dev/null; sleep 3
pids=$(pgrep -f '[f]ila_d3100\.sh|[w]ifi_round\.sh|[d]2_wifi_full\.sh|[r]un_wifi\.sh|[s]entinel_stall\.sh|[v]ps_stats\.sh|[l]wip_rst\.py' | grep -vx "$$")
[ -n "$pids" ] && kill -9 $pids 2>/dev/null
FORCE=1 "$W/wifi_cleanup_all.sh"
pkill -x tcpdump 2>/dev/null
echo "$(date -u '+%F %T') PARADO ($MOT)" >> "$LOG"
[ -d "$RUN" ] && mv "$RUN" "$RUN.rej-$(date -u +%m%d%H%M)"
echo "restam: $(pgrep -fc '[t]opo_wifi|[w]mediumd|[d]2_wifi_full') proc, $(docker ps -q | wc -l) contêineres"
