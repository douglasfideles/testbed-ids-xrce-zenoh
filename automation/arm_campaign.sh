#!/usr/bin/env bash
# =====================================================================
# ARMA a campanha de 3 dias, 100% hands-off (2 fases: XRCE depois Zenoh).
# Roda no PC (WSL). Gera YAMLs + phases.json para um T0, faz deploy nos dois
# hosts, instala units e ARMA os controladores (que esperam até T0).
#
# Uso:
#   ./arm_campaign.sh "2026-11-03 08:00:00"        # fases de 36h (produção)
#   ./arm_campaign.sh "2026-10-25 01:10:00" 0.05   # TESTE: fases de 3min
#   ./arm_campaign.sh "2026-11-01 12:00:00" 36 xrce # SÓ a fase XRCE (recoleta run4)
#
# 3º argumento: xrce | zenoh | both (padrão both). Antes de mexer em qualquer host,
# confere que os nós do(s) protocolo(s) estão publicando, que o Orange responde e que
# o relógio Orange≈Pi (<1 s, medido via ssh; o gate do orquestrador é 1,5 s) — se algo
# falhar, aborta sem armar. O orquestrador ANEXA em labels-<fase>.csv, então rótulos de
# um run anterior são renomeados para .bak-<data> antes do deploy.
#
# Depois é só deixar rodar (PC pode desligar). Abortar:
#   ssh pi   'sudo systemctl disable --now testbed-campaign; sudo systemctl stop testbed-capture'
#   ssh orng 'sudo systemctl disable --now attack-campaign; sudo systemctl stop orchestrator@xrce-3d orchestrator@zenoh-3d'
# =====================================================================
set -eu
REPO="/mnt/d/PROJETOS/react/Git/testbed-ids-xrce-zenoh"
PIKEY="$HOME/.ssh/raspb4private"; PI="dfidele@192.168.0.101"
ORKEY="$HOME/.ssh/orange_zero2w"; OR="douglorange@192.168.0.102"
PW="${TESTBED_SUDO_PW:?defina TESTBED_SUDO_PW no ambiente (senha de sudo do Pi/Orange; nao gravar em arquivo versionado)}"
T0="${1:?informe o T0: 'AAAA-MM-DD HH:MM:SS'}"; PH="${2:-36}"; MODE="${3:-both}"
case "$MODE" in xrce|zenoh|both) ;; *) echo "modo inválido: $MODE (xrce|zenoh|both)"; exit 2;; esac
# Run4 (01/11): a placa do zenoh-3 (D0:EF:76:58:99:B8) virou xrce-2 e ficou com a reserva
# .109; zenoh-2 está em .104. Estas listas alimentam a checagem E o BPF de cada fase.
# 04/11: a placa D0:EF:76:58:99:B8 voltou a ser zenoh-3 (.109) para a recoleta Zenoh; o
# XRCE ficou com xrce-1 (.103) e xrce-3 (.105). ATENÇÃO: a lista do OUTRO protocolo vira
# exclusão no BPF — um IP errado aqui tira um nó do pcap.
# FASE XRCE (run7): xrce-1 .103, xrce-2 = placa D0:EF:76:58:99:B8 .109, xrce-3 .105.
# Zenoh (.107 .104) entram só como exclusão de BPF nesta fase.
# FASE ZENOH (run7): zenoh-1 .107, zenoh-2 .104, zenoh-3 = placa D0:EF:76:58:99:B8 .109.
# XRCE (.103 .105, flash apagada) entram só como exclusão de BPF nesta fase.
XRCE_NODES="192.168.0.103 192.168.0.105"
ZENOH_NODES="192.168.0.107 192.168.0.104 192.168.0.109"

echo "== 0) checagens (modo=$MODE) =="
ssh -n -o ConnectTimeout=8 -i "$ORKEY" "$OR" true || { echo "ABORTA: Orange não responde"; exit 1; }
# Offset por NTP cru medido NO Orange contra o Pi (mediana de 5), com a mesma função do
# gate do orquestrador. Comparar `date` de duas sessões ssh mede a latência do ssh, não o relógio.
OFF=$(ssh -n -i "$ORKEY" "$OR" "cd ~/attacks && python3 -c 'import orchestrator as o, statistics as st; print(abs(st.median(o.ntp_offset(\"192.168.0.101\") for _ in range(5))))'")
echo "relógio |Pi-Orange| = ${OFF}s"
python3 -c "import sys; sys.exit(0 if $OFF < 1.0 else 1)" || { echo "ABORTA: relógios divergem"; exit 1; }
# Só checa nós de fase que começa AGORA (o broker do outro protocolo pode estar desligado).
check_nodes() {  # $1 = filtro BPF, $2.. = IPs que precisam aparecer
    local bpf="$1"; shift
    local out; out=$(ssh -n -i "$PIKEY" "$PI" "echo $PW | sudo -S -p '' timeout 10 tcpdump -nn -i eth0 '$bpf' 2>/dev/null" | awk '{print $3}')
    for ip in "$@"; do
        local n; n=$(grep -c "^$ip\." <<<"$out" || true)
        echo "  $ip: $n pkts/10s"
        [ "$n" -ge 5 ] || { echo "ABORTA: nó $ip mudo"; exit 1; }
    done
}
[ "$MODE" = zenoh ] || check_nodes "udp port 8888" $XRCE_NODES
[ "$MODE" = xrce ] || [ "$MODE" = both ] || check_nodes "tcp port 7447" $ZENOH_NODES

echo "== 1) gera YAMLs e phases.json (T0=$T0, fase=${PH}h) =="
cd "$REPO/configs"
T0X="$T0"
read T0Z STOP PHASES_JSON < <(python3 - "$T0" "$PH" "$MODE" "$XRCE_NODES" "$ZENOH_NODES" <<'PY'
import sys, datetime, json
t0=datetime.datetime.strptime(sys.argv[1],"%Y-%m-%d %H:%M:%S"); ph=float(sys.argv[2]); mode=sys.argv[3]
xn, zn = sys.argv[4].split(), sys.argv[5].split()   # cada fase exclui os nós do OUTRO protocolo
t1=t0+datetime.timedelta(hours=ph); t2=t0+datetime.timedelta(hours=2*ph)
if mode=="zenoh": t1, t2 = t0, t1   # zenoh sozinha começa no T0
f="%Y-%m-%d %H:%M:%S"
px={"name":"xrce","start":t0.strftime(f),"end":t1.strftime(f),"broker_on":"xrce-agent","broker_off":"zenohd",
  "bpf_exclude":zn,"orchestrator_instance":"xrce-3d"}
pz={"name":"zenoh","start":t1.strftime(f),"end":t2.strftime(f),"broker_on":"zenohd","broker_off":"xrce-agent",
  "bpf_exclude":xn,"orchestrator_instance":"zenoh-3d"}
sel={"xrce":[px],"zenoh":[pz],"both":[px,pz]}[mode]
phases={"stop":sel[-1]["end"],"phases":sel}
json.dump(phases,open("/tmp/campaign_phases.json","w"),indent=2)
# imprime: T0Z(sem espaço) STOP(sem espaço) ok  — usamos o arquivo, não o stdout p/ datas
print(t1.strftime("%Y-%m-%dT%H:%M:%S"), t2.strftime("%Y-%m-%dT%H:%M:%S"), "ok")
PY
)
T0Z="${T0Z/T/ }"
: > /tmp/arm_g1.txt; : > /tmp/arm_g2.txt; YAMLS=""
# CAMPAIGN_XRCE / CAMPAIGN_ZENOH (opcionais): cronograma PRONTO, só deslocado para o T0
# (shift_campaign.py). É o caminho das RÉPLICAS EXATAS (configs/frozen/*-36h-classic.yaml):
# o gen_campaign_3d.py de hoje soma os ataques de protocolo do run6 e NÃO regera as 279
# janelas do run4/run5. Sem as variáveis, o comportamento é o de sempre (regera).
gen_or_shift() {   # <xrce|zenoh> <T0> <saida.yaml> <log>
    local frozen; if [ "$1" = xrce ]; then frozen="${CAMPAIGN_XRCE:-}"; else frozen="${CAMPAIGN_ZENOH:-}"; fi
    if [ -n "$frozen" ]; then
        case "$frozen" in /*) ;; *) frozen="$REPO/$frozen";; esac
        [ -f "$frozen" ] || { echo "ABORTA: cronograma $frozen não existe"; exit 1; }
        # 20/12 (NSB-fisico c2): aceita também os congelados de 12 h do run6 (*-12h-proto.yaml);
        # a duração da fase tem de bater com o "<N>h" do nome do arquivo.
        case "$(basename "$frozen")" in *-"${PH}"h-*) ;; *) echo "ABORTA: cronograma $(basename "$frozen") não é de ${PH} h"; exit 1;; esac
        echo "  $1: cronograma congelado $(basename "$frozen") deslocado para $2"
        python3 shift_campaign.py "$frozen" "$2" > "$3" 2>"$4"
    else
        python3 gen_campaign_3d.py "$1" "$2" "$PH" > "$3" 2>"$4"
    fi
}
[ "$MODE" = zenoh ] || { gen_or_shift xrce "$T0X" campanha-xrce-3d.yaml /tmp/arm_g1.txt; YAMLS="$YAMLS campanha-xrce-3d.yaml"; }
[ "$MODE" = xrce ]  || { [ "$MODE" = zenoh ] && T0Z="$T0X"; gen_or_shift zenoh "$T0Z" campanha-zenoh-3d.yaml /tmp/arm_g2.txt; YAMLS="$YAMLS campanha-zenoh-3d.yaml"; }
cat /tmp/arm_g1.txt /tmp/arm_g2.txt
echo "phases.json:"; cat /tmp/campaign_phases.json

echo "== 2) deploy + instala no ORANGE =="
scp -i "$ORKEY" $YAMLS "$OR":~/attacks/ >/dev/null
STAMP=$(date +%Y%m%d-%H%M%S)
for y in $YAMLS; do
    L="attacks/labels-${y#campanha-}"; L="${L%.yaml}.csv"
    ssh -n -i "$ORKEY" "$OR" "[ -f $L ] && mv $L $L.bak-$STAMP && echo '  rótulos antigos -> $L.bak-$STAMP' || true"
done
scp -i "$ORKEY" "$REPO/automation/controller_orange.py" "$REPO/automation/attack-campaign.service" /tmp/campaign_phases.json "$OR":/tmp/ >/dev/null
ssh -n -i "$ORKEY" "$OR" "echo $PW | sudo -S -p '' bash -c '
  install -m755 /tmp/controller_orange.py /usr/local/bin/controller_orange.py
  install -m644 /tmp/attack-campaign.service /etc/systemd/system/attack-campaign.service
  install -D -m644 /tmp/campaign_phases.json /usr/local/etc/campaign_phases.json
  systemctl daemon-reload; rm -f /tmp/controller_orange.py /tmp/attack-campaign.service /tmp/campaign_phases.json'"

echo "== 3) deploy + instala no PI =="
scp -i "$PIKEY" "$REPO/automation/controller_pi.py" "$REPO/automation/testbed-campaign.service" "$REPO/capture/testbed-capture.service" /tmp/campaign_phases.json "$PI":/tmp/ >/dev/null
ssh -n -i "$PIKEY" "$PI" "echo $PW | sudo -S -p '' bash -c '
  install -m755 /tmp/controller_pi.py /usr/local/bin/controller_pi.py
  install -m644 /tmp/testbed-campaign.service /etc/systemd/system/testbed-campaign.service
  install -m644 /tmp/testbed-capture.service /etc/systemd/system/testbed-capture.service
  install -D -m644 /tmp/campaign_phases.json /usr/local/etc/campaign_phases.json
  systemctl daemon-reload; rm -f /tmp/controller_pi.py /tmp/testbed-campaign.service /tmp/testbed-capture.service /tmp/campaign_phases.json'"

echo "== 4) ARMA os controladores (esperam até T0) =="
ssh -n -i "$PIKEY" "$PI" "echo $PW | sudo -S -p '' systemctl enable --now testbed-campaign" 2>&1 | tail -1
ssh -n -i "$ORKEY" "$OR" "echo $PW | sudo -S -p '' systemctl enable --now attack-campaign" 2>&1 | tail -1
echo "== ARMADO. Início em $T0. Acompanhe no dashboard http://192.168.0.101:8080 =="
