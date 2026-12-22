#!/bin/bash
# =====================================================================
# Setup do ambiente D2-wifi na VPS — RODAR COMO ROOT (su - ; bash este_script).
# Idempotente: pode re-rodar; cada etapa checa antes de agir. Ubuntu 24.04/26.04.
#
# Instala: Docker, Mininet-WiFi (confere o mac80211_hwsim, sem persistir no boot), Containernet, wmediumd,
# e constrói as imagens d2/* (bridge) + d2/broker_*_wifi. No fim, dica da sanidade.
#
# Pré: o código já está em ~<user>/testbed-d2wifi (staged por rsync). Passe o usuário normal
# em DEV_USER (default: douglas) p/ adicionar ao grupo docker e achar o código.
# =====================================================================
set -u
DEV_USER="${DEV_USER:-douglas}"
HOME_DIR=$(getent passwd "$DEV_USER" | cut -d: -f6)
REPO="${REPO:-$HOME_DIR/testbed-d2wifi}"
D2="$REPO/d2-emulation"
step(){ echo; echo "===== $* ====="; }
die(){ echo "!!! FALHOU: $*"; exit 1; }
[ "$(id -u)" = 0 ] || die "rode como root (su -)"
[ -d "$D2" ] || die "código não encontrado em $D2 (faça o rsync primeiro)"

export DEBIAN_FRONTEND=noninteractive

step "1/7 pacotes de base"
apt-get update -y || die "apt update"
apt-get install -y --no-install-recommends \
    ca-certificates curl git rsync kmod iproute2 iw ethtool tcpdump dnsmasq-base net-tools \
    build-essential python3 python3-pip python3-yaml python3-setuptools uidmap \
    hostapd wpasupplicant iptables pkg-config python3-dev python3-numpy python3-matplotlib \
    python3-psutil python3-bitstring openvswitch-switch \
    python3-docker python3-iptables python3-pytest python3-more-itertools || die "apt install base"

step "2/7 Docker Engine"
if ! command -v docker >/dev/null 2>&1; then
    curl -fsSL https://get.docker.com | sh || die "install docker"
fi
systemctl enable --now docker || true
getent group docker >/dev/null || groupadd docker
id -nG "$DEV_USER" | grep -qw docker || usermod -aG docker "$DEV_USER"
docker run --rm hello-world >/dev/null 2>&1 && echo "docker OK" || echo "AVISO: hello-world falhou (checar daemon)"

step "3/7 mac80211_hwsim (só confere que carrega; NÃO persiste no boot)"
# Máquina compartilhada: nada de rádios virtuais no boot. O mn-wifi carrega o módulo quando
# roda e o `mn -c` descarrega no fim.
rm -f /etc/modules-load.d/hwsim.conf /etc/modprobe.d/hwsim.conf
modprobe mac80211_hwsim radios=2 || die "modprobe mac80211_hwsim"
echo -n "phys: "; ls /sys/class/ieee80211 2>/dev/null | tr '\n' ' '; echo
modprobe -r mac80211_hwsim 2>/dev/null || true

step "4/7 Mininet-WiFi"
if ! python3 -c "import mn_wifi" 2>/dev/null; then
    cd "$HOME_DIR"
    [ -d mininet-wifi ] || git clone https://github.com/intrig-unicamp/mininet-wifi || die "clone mn-wifi"
    cd mininet-wifi
    # Ubuntu 26.04 / Python 3.14 — dois ajustes no mininet-wifi antes de instalar:
    # (a) o instalador faz `pip install "numpy<2" FlightRadarAPI ... skyfield`: numpy<2 não existe
    #     p/ 3.14 e o resto força upgrade do certifi do sistema (pip falha). numpy/matplotlib/
    #     pillow/bitstring/requests vêm do apt (etapa 1), então a linha do pip vira no-op.
    # (b) mn_wifi/net.py importa FlightRadarAPI (rastreio de voos) no topo; este cenário não usa,
    #     então o import passa a ser opcional em vez de instalar pacotes pip no Python do sistema.
    sed -i 's/^\( *\)\${PYTHON} -m pip install .*FlightRadarAPI.*$/\1echo "pip extras pulados (deps vêm do apt)"/' util/install.sh
    sed -i 's/^from FlightRadarAPI import FlightRadar24API$/try:\n    from FlightRadarAPI import FlightRadar24API\nexcept ImportError:\n    FlightRadar24API = None/' mn_wifi/net.py
    # (c) mn_wifi/telemetry.py força matplotlib.use('TkAgg') no import, que falha em servidor sem
    #     tela (matplotlib recusa backend interativo em modo headless): cai para 'Agg'.
    sed -i "s/^matplotlib.use('TkAgg')$/try:\n    matplotlib.use('TkAgg')\nexcept ImportError:\n    matplotlib.use('Agg')/" mn_wifi/telemetry.py
    # Partes do instalador rodadas separadamente e só se faltarem: -W (hostapd/wpa_supplicant
    # com patch) NÃO é idempotente — reaplicar o patch aborta. Sem -f/-v (OpenFlow/OVS do fonte:
    # o OVS vem do apt na etapa 1).
    [ -x /usr/local/bin/hostapd ] || { yes "" | util/install.sh -W || die "mn-wifi -W (hostapd/wpa_supplicant)"; }
    command -v wmediumd >/dev/null 2>&1 || { yes "" | util/install.sh -l || die "mn-wifi -l (wmediumd)"; }
    yes "" | util/install.sh -n || die "mn-wifi -n (mininet + núcleo mn_wifi; Ubuntu 26.04 é novo)"
    python3 -c "import mn_wifi" || die "mn_wifi não importa após instalar"
fi
echo "mn-wifi OK"

step "5/7 Containernet (fork ramonfontes, DockerSta)"
# Só o pacote Python `containernet` é instalado (copiado p/ o site-packages). O util/install.sh
# do fork NÃO é usado: ele clona e reinstala um 2º mininet-wifi e repete o `pip install
# "numpy<2"`, que tenta trocar o numpy do sistema. Mininet/mn_wifi já vêm da etapa 4; o SDK
# `docker` e demais deps vêm do apt (etapa 1).
if ! python3 -c "from containernet.net import Containernet; from containernet.node import DockerSta" 2>/dev/null; then
    cd "$HOME_DIR"
    [ -d containernet ] || git clone https://github.com/ramonfontes/containernet || die "clone containernet"
    SITE=$(python3 -c "import site; print(site.getsitepackages()[0])")
    mkdir -p "$SITE"; rm -rf "$SITE/containernet"
    cp -r containernet/containernet "$SITE/" || die "copiar pacote containernet"
    # BUG do fork: DockerSta.startShell abre `bash --norc -is` SEM --noediting (o Mininet oficial
    # usa). Com bash >= 5.1 o readline liga o bracketed paste (\e[?2004h/l) e TODO cmd() da
    # estação devolve lixo -> estação nunca é configurada/associada. Mesmo fix do upstream.
    sed -i "s/'--norc', '-is'/'--norc', '--noediting', '-is'/g" "$SITE/containernet/node.py"
    python3 -m py_compile "$SITE/containernet/node.py" || die "containernet/node.py não compila após o patch"
    ( cd /tmp && python3 -c "from containernet.net import Containernet; from containernet.node import DockerSta" ) \
        || die "containernet+DockerSta não importa"
fi
echo "containernet OK"

step "6/7 wmediumd"
command -v wmediumd >/dev/null 2>&1 && echo "wmediumd OK ($(command -v wmediumd))" || \
    echo "AVISO: wmediumd não no PATH (o mn-wifi costuma instalar em util/; checar antes do piloto)"

step "7/7 imagens Docker (d2/* + broker wifi)"
chown -R "$DEV_USER":"$DEV_USER" "$REPO" 2>/dev/null || true
cd "$D2"
./build_images.sh || die "build_images.sh"
wifi/build_images_wifi.sh || die "build_images_wifi.sh"
docker images 'd2/*' --format '  {{.Repository}}:{{.Tag}}  {{.Size}}'

echo
echo "===== SETUP COMPLETO ====="
echo "Próximo (como root): sanidade do Wi-Fi:"
echo "  cd $D2/wifi && python3 sanity_wifi.py --stage native"
echo "  python3 sanity_wifi.py --stage docker --image d2/node_zenohpico"
echo "  python3 sanity_wifi.py --stage medium --image d2/node_zenohpico"
echo "  python3 sanity_wifi.py --stage exec   --image d2/node_zenohpico"
echo "(DEV_USER=$DEV_USER foi adicionado ao grupo docker; re-login dele p/ usar docker sem root.)"
