#!/usr/bin/env python3
# =====================================================================
# D2-wifi — topologia estrela em Wi-Fi 802.11 REAL (Mininet-WiFi + Containernet + hwsim),
# espelho do D1 físico, reusando as MESMAS imagens Docker do D2 bridge. Rodar como root.
#
#   PROTO=zenoh RUNDIR=<dir> [CAMPAIGN=<campaign.yaml> | T0="AAAA-MM-DD HH:MM:SS" | GO_FILE=<arq>]
#        [SPAN=36] [SLICE=i/n] [IPB=10.0.0] [ZENOH_UDP=0] [DHCP=1] [DHCP_LEASE=30]
#        [WIFI_MEDIUM=interference] [WIFI_EXP=3.5] [WIFI_ERROR_PROB=0]
#        [NODE_SYSCTLS="net.ipv4.tcp_timestamps=0"] [NAME_PREFIX=s3-] [SLICE_ID=3]
#        [PILOT=1 PILOT_MIN=0.5] python3 topo_wifi.py
#
# O que muda vs. o D2 bridge (run_campaign.sh): a REDE. Antes = bridge Docker "perfeita" com
# IP estático; agora = BSS 802.11 (1 AP + estações), com airtime/contenção/perda pelo wmediumd.
# O resto é idêntico: mesmas imagens, mesmo orquestrador, mesmos rótulos, mesmo pcap Ethernet
# consumido pelo process_emu.sh.
#
# Captura: tcpdump na wlan da estação-broker (= wlan0 do Pi no D1).
#
# BROKER_WIRED=1 (v6, frente c5; sem a variável nada muda): o broker deixa de ser estação e vira
# host Docker ligado ao AP por um enlace COM FIO (veth numa porta da bridge OVS do AP), como o Pi
# do testbed físico, que é cabeado ao roteador. Nós e atacante continuam no Wi-Fi: cada pacote
# atacante->broker cruza o ar UMA vez (atacante->AP) e segue pelo cabo. A captura passa para a
# interface com fio do broker (<nome>-eth0, a eth0 do Pi). Ficam iguais: DHCP do roteador .1,
# multicast 224/4 (rota na interface com fio; a OVS repassa o multicast do ar para o cabo),
# 2º IPv4 (.110), tcp_timestamps=0 nos nós, anúncio do Agent e o isolamento por netns da fatia
# (o meio sem fio só tem nós e atacante; a bridge OVS é da fatia). O DF_DOWNLINK ganha um filtro
# flower por MAC de destino, porque o quadro que vem do cabo entra na fila do AP pela OVS, com o
# cabeçalho de rede já depois do Ethernet (o u32 "at 0" da v5 só casa o quadro reencaminhado
# dentro da BSS).
#
# VÁRIAS FATIAS AO MESMO TEMPO (uma instância deste script por fatia, na mesma máquina):
#   O kernel aceita UM wmediumd por namespace de rede ("netgroup" do hwsim) e o encerramento
#   padrão do Mininet-WiFi mata hostapd/wmediumd/rádios da MÁQUINA INTEIRA. Por isso cada fatia:
#   - cria os rádios e roda o wmediumd dentro de um netns próprio (d2s<SLICE_ID>): o netgroup do
#     rádio é fixado na criação, então o meio sem fio fica isolado mesmo depois de o rádio voltar
#     à raiz (AP/OVS/hostapd) ou entrar no contêiner (estação). Feito por wrappers no PATH;
#   - usa um socket de controle do wmediumd só dela (bind-mount privado de /run);
#   - mapeia rádio->interface só pelos próprios rádios (sysfs), sob um lock global de subida;
#   - encerra só o que é dela (nada de rmmod, pkill global ou `mn -c`).
#   O processo Python fica no namespace raiz, onde estão OVS, hostapd e Docker.
# =====================================================================
import os, sys, time, datetime, yaml, fcntl, glob, json, shutil, signal, socket, subprocess, threading, traceback


def log(*a): print(*a, flush=True)
def utcnow(): return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
def env(k, d=None): return os.environ.get(k, d)
def run(cmd): return subprocess.call(cmd, shell=True)


HERE = os.path.dirname(os.path.abspath(__file__))
D2 = os.path.dirname(HERE)
PROTO = env("PROTO") or sys.exit("defina PROTO=xrce|zenoh")
RUNDIR = os.path.abspath(env("RUNDIR", "."))
IPB = env("IPB", "10.0.0")
PFX = env("NAME_PREFIX", "")            # prefixo único por fatia (nomes de contêiner/AP)
SID = int(env("SLICE_ID", "0")) & 0xff  # id da fatia: 4º octeto do MAC, SSID e netns
SSID = env("SSID", "") or ("d2wifi%s" % (PFX or ""))   # SSID vazio do shell != ausente
def M(tail): return "00:02:00:%02x:%s" % (SID, tail)  # MAC único por fatia
NNODES = int(env("NNODES", "3"))        # nós por BSS (3 = D1/D2/v4; >3 = escala do D3)
_FIXED = {"broker": "br", "attacker": "atk"}
def _short(base):
    return _FIXED.get(base) or ("n" + base[4:] if base.startswith("node") else base)
def nm(base):
    # com prefixo, <pfx>+curto; sem prefixo, nome inteiro. Mantém <nome>-wlan0 <= 15 chars.
    return (PFX + _short(base)) if PFX else base
def node_bases(): return ["node%d" % i for i in range(1, NNODES + 1)]
def all_bases():  return ["broker"] + node_bases() + ["attacker"]
AP_NAME = (PFX + "ap") if PFX else "ap1"
for _n in [nm(b) + "-wlan0" for b in all_bases()] + [AP_NAME + "-wlan1"]:
    if len(_n) > 15:
        sys.exit("nome de interface > 15 caracteres (IFNAMSIZ): %s — encurte NAME_PREFIX/SLICE_ID ou NNODES" % _n)
def _df_node_ids():
    v = (env("DF_DOWNLINK_NODES", "all") or "all").strip()
    if v in ("", "all"): return list(range(1, NNODES + 1))
    ids = []
    for part in v.replace(";", ",").split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-"); ids += list(range(int(a), int(b) + 1))
        elif part:
            ids.append(int(part))
    return [i for i in ids if 1 <= i <= NNODES]
def _ring_pos(i, n):
    import math as _m
    if n <= 3:
        return "%d,%d,0" % (40 + i * 6, 56 + i * 3)      # posição histórica (N<=3 = v4)
    r = 8.0; ang = 2 * _m.pi * (i - 1) / n                # anel a 8 m do AP: mesma faixa de sinal p/ todos
    return "%.1f,%.1f,0" % (50 + r * _m.cos(ang), 50 + r * _m.sin(ang))
ZENOH_UDP = env("ZENOH_UDP", "1") != "0"
DHCP = env("DHCP", "0") == "1"
DHCP_LEASE = int(env("DHCP_LEASE", "30"))
WIFI_MEDIUM = env("WIFI_MEDIUM", "interference")    # interference | error_prob
WIFI_EXP = float(env("WIFI_EXP", "3.5"))            # expoente log-distância (indoor ~3–4)
WIFI_ERROR_PROB = float(env("WIFI_ERROR_PROB", "0"))
NODE_SYSCTLS = env("NODE_SYSCTLS", "net.ipv4.tcp_timestamps=0")
PILOT = bool(env("PILOT"))
PILOT_MIN = env("PILOT_MIN", "0.5")
# Anúncio RTPS do Agent como no D1 (ver patch_broker_anuncio.py): machine-id e PID mínimo do Agent. Vazio/0 = como antes.
BROKER_MACHINE_ID = env("BROKER_MACHINE_ID", "")
BROKER_MIN_PID = int(env("BROKER_MIN_PID", "0"))
# Atraso na descida AP->nós SÓ nas janelas de discovery_flood: "atraso_ms,jitter_ms[,perda_%]".
# Vazio = desligado. Ver df_downlink().
DF_DOWNLINK = env("DF_DOWNLINK_%s" % PROTO.upper(), env("DF_DOWNLINK", ""))   # por protocolo, se definido
SPAN = env("SPAN", "36")
SLICE = env("SLICE", "1/1")
GO_FILE = env("GO_FILE")                # barreira: T0 comum escrito pelo lançador
T0 = env("T0")
CAMPAIGN = env("CAMPAIGN")

CAPDIR = os.path.join(RUNDIR, "capture"); os.makedirs(CAPDIR, exist_ok=True)
LABDIR = os.path.join(RUNDIR, "labels");  os.makedirs(LABDIR, exist_ok=True)
if CAMPAIGN:
    CAMPAIGN = os.path.abspath(CAMPAIGN)
    CAMPDIR = os.path.dirname(CAMPAIGN)
elif GO_FILE or T0:
    CAMPDIR = os.path.join(RUNDIR, "campaigns"); os.makedirs(CAMPDIR, exist_ok=True)
else:
    sys.exit("defina CAMPAIGN=<campaign.yaml>, T0=<inicio UTC> ou GO_FILE=<barreira>")
TRACES = env("TRACES") or os.path.join(D2, "..", "firmware", "traces_edge-iiotset")
TRACES = os.path.abspath(TRACES)

# nós: node_id -> octeto (= nodes_lib.sh / D1). trace node((id-1)%4+1).
def _node_octets(proto, n):
    base = [103, 109, 105] if proto == "xrce" else [107, 104, 109]
    out = list(base[:n]); skip = set([1, 101, 102] + base); o = 2
    while len(out) < n and o <= 254:
        if o not in skip: out.append(o)
        o += 1
    if len(out) < n: sys.exit("NNODES=%d passa do máximo da /24 (251)" % n)
    return out[:n]
# NODE_OCTETS (opcional): octetos exatos dos nós, separados por vírgula. Usado quando o espelho
# precisa dos IPs de UMA rodada específica (ex.: NetSecBed XRCE do run6 = 2 nós em .103 e .105, que
# o gerador não daria nessa ordem). Tem de ter NNODES entradas. Vazio = regra do nodes_lib.
_no = (env("NODE_OCTETS", "") or "").replace(";", ",")
if _no.strip():
    OCTS = [int(x) for x in _no.split(",") if x.strip()]
    if len(OCTS) != NNODES: sys.exit("NODE_OCTETS tem %d octetos, NNODES=%d" % (len(OCTS), NNODES))
else:
    OCTS = _node_octets(PROTO, NNODES)  # nós 1..3 = octetos do D1; 4..N preenchem a /24
BROKER_OCT, ATT_OCT = 101, 102
BROKER_IP, ATT_IP = "%s.%d" % (IPB, BROKER_OCT), "%s.%d" % (IPB, ATT_OCT)
# segundo IPv4 do broker na mesma interface, como o Pi do D1 (.101 e .110): muda o anúncio RTPS do Agent
# (2 endereços de origem, lista de locators maior) e o HELLO do zenohd (2 locators). Vazio = como na rodada de 02/12.
BROKER_IP2_OCT = env("BROKER_IP2_OCT", "")
# v6 (c5): broker cabeado ao AP (ver cabeçalho). Só "1" liga; ausente/vazio/0 = estação Wi-Fi (v5).
BROKER_WIRED = env("BROKER_WIRED", "") == "1"
# v6 fase 2 (B7, aprovado pelo Douglas 11/12): portas TCP abertas no broker emulado, como o Pi do D1
# (22 = sshd e 8080 abertas). Sem elas o Scan (nmap -sT) recebe SYN->RST em todas as portas fora de
# 7447/8888; com elas há handshake completo nas mesmas portas do D1. Mecanismo = LISTEN=1 do
# docs/v6/pilotos/scripts/pilot_multi.sh: listener bobo DENTRO do contêiner do broker (network_mode
# none -> só as interfaces da fatia) que aceita e fecha, sem serviço. "1" = 22,8080; lista "22,8080"
# = essas portas; ausente/vazio/"0" = desligado (nada muda, linha de comando da v5/v6 fase 1).
_bl = (env("BROKER_LISTEN_TCP", "") or "").strip()
BROKER_LISTEN_TCP = [] if _bl in ("", "0") else ([22, 8080] if _bl == "1" else
                    [int(p) for p in _bl.replace(";", ",").split(",") if p.strip()])

# ---- isolamento por fatia ---------------------------------------------------------------
NS = "d2s%d" % SID                     # netns que dá o netgroup (meio sem fio) desta fatia
SLDIR = "/var/lib/d2wifi/s%d" % SID    # bin/ (wrappers), run/ (socket do wmediumd), cwd/
                                       # (não em /run: tmpfs noexec — o PATH pularia os wrappers)
WMD_SOCK = SLDIR + "/run/wmediumd.sock"
LOCK_PATH = "/run/lock/d2wifi-setup.lock"
STATE = {"pid": os.getpid(), "sid": SID, "netns": NS, "proto": PROTO, "prefix": PFX, "ap": AP_NAME, "nnodes": NNODES}
if BROKER_WIRED:
    STATE["broker_wired"] = True
_net = None
_helpers = []                           # processos auxiliares no host (emissor DHCP)
_stop_evt = threading.Event()


def save_state():
    try:
        with open(os.path.join(RUNDIR, "state.json"), "w") as f:
            json.dump(STATE, f, indent=1)
    except OSError:
        pass


def mark(name, text=""):
    with open(os.path.join(RUNDIR, name), "w") as f:
        f.write(text + "\n")


def iso_setup():
    "netns + wrappers de hwsim_mgmt/wmediumd + diretório de trabalho próprios da fatia."
    real = {}
    for p in ("hwsim_mgmt", "wmediumd", "iw", "ip", "ovs-vsctl", "hostapd"):
        real[p] = shutil.which(p)
        # WMEDIUMD_BIN: binário alternativo do wmediumd (ex.: com o buffer do socket netlink
        # aumentado, piloto de 07/12 sobre a perda dentro das rajadas de Fuzzing).
        if p == "wmediumd" and os.environ.get("WMEDIUMD_BIN"):
            real[p] = os.environ["WMEDIUMD_BIN"]
        if not real[p]:
            sys.exit("ERRO: %s não encontrado no PATH" % p)
    if run("modprobe mac80211_hwsim radios=0") != 0:
        sys.exit("ERRO: modprobe mac80211_hwsim falhou")
    shutil.rmtree(SLDIR, ignore_errors=True)
    for d in ("bin", "run", "cwd"):
        os.makedirs(os.path.join(SLDIR, d))
    run("ip netns del %s 2>/dev/null" % NS)
    if run("ip netns add %s" % NS) != 0:
        sys.exit("ERRO: ip netns add %s falhou" % NS)
    run("ip netns exec %s ip link set lo up" % NS)
    # hwsim_mgmt: cria o rádio DENTRO do netns (netgroup da fatia) e devolve o phy à raiz, onde
    # o Mininet-WiFi o encontra. Apagar: o rádio pode estar na raiz (AP) ou ainda no netns.
    with open(SLDIR + "/bin/hwsim_mgmt", "w") as f:
        f.write("""#!/bin/sh
REAL=%s; NS=%s
if [ "$1" = "-c" ]; then
    ip netns exec $NS $REAL "$@"; rc=$?
    n=""; prev=""
    for a in "$@"; do [ "$prev" = "-n" ] && n=$a; prev=$a; done
    if [ $rc -eq 0 ] && [ -n "$n" ]; then ip netns exec $NS iw phy "$n" set netns 1 || rc=1; fi
    exit $rc
fi
$REAL "$@" 2>/dev/null || ip netns exec $NS $REAL "$@"
""" % (real["hwsim_mgmt"], NS))
    # wmediumd: roda no netns da fatia (registro próprio no kernel) e enxerga /run privado, de
    # modo que o socket fixo /var/run/wmediumd.sock vira <SLDIR>/run/wmediumd.sock no host.
    with open(SLDIR + "/bin/wmediumd", "w") as f:
        f.write("""#!/bin/sh
exec ip netns exec %s /bin/sh -c 'mount --bind %s/run /run && exec %s "$@"' wmediumd "$@"
""" % (NS, SLDIR, real["wmediumd"]))
    os.chmod(SLDIR + "/bin/hwsim_mgmt", 0o755)
    os.chmod(SLDIR + "/bin/wmediumd", 0o755)
    os.environ["PATH"] = SLDIR + "/bin:" + os.environ.get("PATH", "")
    for p in ("hwsim_mgmt", "wmediumd"):
        if shutil.which(p) != SLDIR + "/bin/" + p:
            sys.exit("ERRO: o wrapper de %s não é o primeiro do PATH (%s) — fatia sem isolamento" % (p, shutil.which(p)))
    os.chdir(SLDIR + "/cwd")            # .apconf/.staconf do mn-wifi são relativos ao cwd


def own_phys():
    pre = "mn%05dp" % os.getpid()
    try:
        return sorted(p for p in os.listdir("/sys/kernel/debug/ieee80211") if p.startswith(pre))
    except OSError:
        return []


def scoped_kill(cls=None):
    "Substitui o Cleanup.kill_mod_proc do Mininet-WiFi: encerra SÓ o que é desta fatia."
    from mn_wifi.module import Mac80211Hwsim
    from mn_wifi.wmediumdConnector import w_server, WStarter
    pid = os.getpid()
    Mac80211Hwsim.reset()
    subprocess.call(["pkill", "-9", "-f", "hostapd -B mn%d_" % pid])
    cfg = getattr(WStarter, "wmd_config_name", None)
    if cfg:
        subprocess.call(["pkill", "-9", "-f", cfg])     # o wmediumd desta fatia (config único)
    try:
        w_server.disconnect()
    except Exception:
        pass
    w_server.connected = False
    for p in own_phys():
        subprocess.call(["hwsim_mgmt", "-x", p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for f in glob.glob("mn%d_*" % pid) + glob.glob("*.staconf") + glob.glob("*.apconf") + glob.glob("*.nodeParams"):
        try:
            os.remove(f)
        except OSError:
            pass


def apply_patches():
    "Torna o Mininet-WiFi seguro para várias instâncias: tudo restrito aos rádios deste processo."
    from mn_wifi.module import Mac80211Hwsim
    from mn_wifi import clean as mwclean
    from mn_wifi.wmediumdConnector import w_server
    pid = os.getpid()
    hwsim_list = ("find /sys/kernel/debug/ieee80211 -name hwsim | cut -d/ -f 6 | "
                  "grep -E '^mn%05dp[0-9]+s[0-9]+$' | sort" % pid)

    def _get_hwsim_list(self=None):
        return hwsim_list

    def _own_wlans():
        out = []
        for p in Mac80211Hwsim.get_intf_list(hwsim_list):
            try:
                out += sorted(os.listdir("/sys/class/ieee80211/%s/device/net" % p))
            except OSError:
                pass
        return out

    def _connect(cls, uds_address=None):
        if cls.connected:
            raise RuntimeError("já conectado ao wmediumd")
        last = None
        for _ in range(150):
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(WMD_SOCK)
                cls.sock = s
                cls.connected = True
                log("*** wmediumd da fatia conectado em %s" % WMD_SOCK)
                return
            except OSError as e:
                last = e
                time.sleep(0.2)
        raise last

    Mac80211Hwsim.get_hwsim_list = _get_hwsim_list
    Mac80211Hwsim.get_wlan_iface = staticmethod(_own_wlans)
    w_server.connect = classmethod(_connect)
    mwclean.Cleanup.kill_mod_proc = classmethod(scoped_kill)


def wmediumd_pid():
    from mn_wifi.wmediumdConnector import WStarter
    cfg = getattr(WStarter, "wmd_config_name", None)
    if not cfg:
        return None
    out = subprocess.run(["pgrep", "-f", cfg], capture_output=True, text=True).stdout.split()
    for p in out:
        try:
            if open("/proc/%s/comm" % p).read().strip() == "wmediumd":
                return int(p)
        except OSError:
            pass
    return None


def check_medium():
    "O wmediumd desta fatia existe, está no netns certo e registrado no kernel?"
    pid = wmediumd_pid()
    if not pid:
        return "wmediumd da fatia não está rodando"
    try:
        ns_w = os.readlink("/proc/%d/ns/net" % pid)
        ns_s = "net:[%d]" % os.stat("/run/netns/%s" % NS).st_ino
    except OSError as e:
        return "não consegui ler o netns do wmediumd (%s)" % e
    if ns_w != ns_s:
        return "wmediumd no netns errado (%s != %s)" % (ns_w, ns_s)
    STATE.update(wmediumd_pid=pid, wmediumd_ns=ns_w)
    return None


def watchdog():
    "Se o wmediumd morrer, o kernel passa a fatia para o meio perfeito sem avisar: marca INVALID."
    pid = STATE.get("wmediumd_pid")
    while pid and not _stop_evt.wait(5):
        if not os.path.exists("/proc/%d" % pid):
            mark("INVALID", "wmediumd (pid %d) morreu em %s UTC" % (pid, utcnow()))
            log("!!! wmediumd da fatia MORREU — fatia inválida (meio perfeito a partir daqui)")
            return


def df_wired_filter_cmds(apif, macs):
    """BROKER_WIRED=1: com o broker no cabo, a resposta do Agent entra na fila da wlan do AP vinda da
    OVS (não do reencaminhamento interno da BSS). Nesse caminho o cabeçalho de rede do skb fica depois
    do Ethernet, e o u32 "at 0" casaria o cabeçalho IP, não o MAC. O flower lê o MAC de destino pelo
    cabeçalho de enlace e casa os dois caminhos. Prio 2: o u32 da v5 continua na frente, intacto.
    Sem BROKER_WIRED devolve [] (nada muda)."""
    if not BROKER_WIRED:
        return []
    return ["tc filter add dev %s parent 1: protocol all prio 2 flower dst_mac %s classid 1:4" % (apif, mac)
            for mac in macs]


_df_done = threading.Event()
def df_downlink(orc_log, macs):
    """Calibração por efeito do DiscoveryFlood físico (D1 run4): enquanto a inundação multicast dura,
    as respostas do Agent saem do Pi na hora mas chegam aos ESP32 com ~2-3 s de atraso. O nó falha o
    ping de 200 ms, apaga a sessão (DELETE repetido a cada 1 s), recria (CREATE_CLIENT ~3 tentativas),
    não recebe os 7 STATUS em 1 s e repete o ciclo ~11 s depois: ~31 reconexões por janela de 2 min.
    O meio emulado não tem esse efeito (65 reconexões na rodada inteira contra ~3.800 no físico).
    Aqui: netem na saída do AP só para quadros com MAC de destino dos nós, ligado no '>> INÍCIO
    discovery_flood' do orquestrador e desligado no '<< FIM'. A captura (no broker) continua vendo
    as respostas saírem sem atraso, como no D1."""
    p = [x for x in DF_DOWNLINK.split(",") if x.strip() != ""]
    d = p[0]; j = p[1] if len(p) > 1 else "0"; loss = float(p[2]) if len(p) > 2 else 0.0
    apif = AP_NAME + "-wlan1"
    def sh(c): return subprocess.run(c, shell=True, capture_output=True, text=True)
    def on():
        log("*** DF_DOWNLINK ligado em %s (%s UTC): atraso %s±%s ms, perda %g %%; qdisc anterior: %s"
            % (apif, utcnow(), d, j, loss, sh("tc qdisc show dev %s" % apif).stdout.strip().replace("\n", " | ")))
        cmds = ["tc qdisc replace dev %s root handle 1: prio bands 4 priomap 1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1" % apif,
                "tc qdisc replace dev %s parent 1:4 handle 40: netem limit 20000 delay %sms %sms%s%s"
                % (apif, d, j, " distribution normal" if float(j) > 0 else "", (" loss %g%%" % loss) if loss > 0 else "")]
        # Quadro reencaminhado pelo AP (mac80211, ieee80211_deliver_skb): protocol 802.3 e offset 0 = MAC de destino.
        for mac in macs:
            h = mac.replace(":", "")
            cmds.append("tc filter add dev %s parent 1: protocol all prio 1 u32 match u32 0x%s 0xffffffff at 0 "
                        "match u16 0x%s 0xffff at 4 flowid 1:4" % (apif, h[:8], h[8:]))
        cmds += df_wired_filter_cmds(apif, macs)
        for c in cmds:
            r = sh(c)
            if r.returncode:
                log("!!! DF_DOWNLINK: falhou '%s': %s" % (c, r.stderr.strip()))
                mark("INVALID", "DF_DOWNLINK não aplicou (%s) em %s UTC" % (r.stderr.strip(), utcnow()))
    def off():
        st = sh("tc -s qdisc show dev %s" % apif).stdout
        st = " ".join(l.strip() for l in st.split("\n") if "netem" in l or "Sent" in l)
        sh("tc qdisc del dev %s root" % apif)
        log("*** DF_DOWNLINK desligado (%s UTC): %s" % (utcnow(), st[:300]))
    active = False; pos = 0; buf = b""
    while True:
        fim = _df_done.wait(0.2) or _stop_evt.is_set()
        try:
            with open(orc_log, "rb") as f:
                f.seek(pos); chunk = f.read(); pos = f.tell()
        except OSError:
            chunk = b""
        buf += chunk
        *lines, buf = buf.split(b"\n")
        for l in lines:
            if b"discovery_flood" not in l:
                continue
            if l.startswith(b">>") and not active:
                on(); active = True
            elif l.startswith(b"<<") and active:
                off(); active = False
        if fim:
            break
    if active:
        off()


def iface_of(node):
    # host com fio (só existe com BROKER_WIRED=1): a interface é a do enlace com o AP (<nome>-eth0)
    if not hasattr(node, "wintfs"):
        try:
            return node.defaultIntf().name
        except Exception:
            return "%s-eth0" % node.name
    try:
        for i in node.wintfs.values():
            return i.name
    except Exception:
        pass
    return "%s-wlan0" % node.name


def wait_assoc(nodes, timeout=90):
    t0 = time.time()
    pend = list(nodes); forced = {}
    while pend and time.time() - t0 < timeout:
        time.sleep(2)
        still = []
        for n in pend:
            if "Connected to" in n.cmd("iw dev %s link 2>/dev/null" % iface_of(n)):
                log("   associada: %s" % n.name)
            else:
                still.append(n)
                # stragglers (assoc marginal sob wmediumd): força connect pelo SSID (único por fatia),
                # repetindo a cada ~8 s. Seguro: cada fatia tem SSID próprio.
                if time.time() - t0 > 8 and time.time() - forced.get(n.name, 0) > 8:
                    forced[n.name] = time.time()
                    n.cmd("iw dev %s connect %s >/dev/null 2>&1 || true" % (iface_of(n), SSID))
        pend = still
    return pend  # os que NÃO associaram


def gen_campaign(t0):
    "Gera a campanha da fatia com o T0 dado (mesmo gerador do D2 bridge)."
    e = dict(os.environ, SLICE=SLICE, RUNDIR=RUNDIR, IPB=IPB)
    out = subprocess.check_output([os.path.join(D2, "gen_campaign_emu.sh"), PROTO, t0, SPAN], env=e)
    camp = out.decode().strip().split("\n")[-1]
    shutil.copyfile(camp, os.path.join(CAPDIR, "%s.campaign.yaml" % PROTO))  # process_emu.sh
    return camp


def teardown():
    "Encerramento restrito à fatia. Idempotente."
    global _net
    _stop_evt.set()
    for p in _helpers:
        try:
            p.terminate()
        except Exception:
            pass
    lock = open(LOCK_PATH, "w")
    fcntl.flock(lock, fcntl.LOCK_EX)
    try:
        if _net is not None:
            try:
                _net.stop()
            except BaseException:
                traceback.print_exc()
            _net = None
        for b in all_bases():
            subprocess.call(["docker", "rm", "-f", "-v", "mn." + nm(b)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.call(["ovs-vsctl", "--if-exists", "del-br", AP_NAME])
        try:
            scoped_kill()
        except Exception:
            traceback.print_exc()
        run("ip netns del %s 2>/dev/null" % NS)
        os.chdir("/")
        shutil.rmtree(SLDIR, ignore_errors=True)
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


def main():
    global _net, CAMPAIGN
    iso_setup()
    from containernet.net import Containernet
    from containernet.node import DockerSta
    from mininet.log import setLogLevel
    setLogLevel("info")
    apply_patches()

    K = 1.0
    if CAMPAIGN:
        K = float(yaml.safe_load(open(CAMPAIGN)).get("time_scale", 1) or 1)

    netkw = {}
    if WIFI_MEDIUM in ("interference", "error_prob"):
        from mn_wifi.link import wmediumd
        if WIFI_MEDIUM == "interference":
            from mn_wifi.wmediumdConnector import interference
            netkw = dict(link=wmediumd, wmediumd_mode=interference, noise_th=-91, fading_cof=3)
        else:
            from mn_wifi.wmediumdConnector import error_prob
            netkw = dict(link=wmediumd, wmediumd_mode=error_prob)
    net = _net = Containernet(ipBase="%s.0/24" % IPB, **netkw)

    log("*** AP (2,4 GHz, canal 1) + estações Docker (broker/nós/atacante) [%s] fatia %d netns %s"
        % (PROTO, SID, NS))
    ap = net.addAccessPoint(AP_NAME, ssid=SSID, mode=env("WIFI_MODE", "g"), channel="1",
                            failMode="standalone", position="50,50,0")

    # Estações SEM a rede padrão do Docker: com ela cada contêiner ganha um eth0 na docker0 e a
    # rota padrão sai por lá — o multicast (DiscoveryFlood, descoberta do Zenoh/XRCE) fugia do
    # Wi-Fi, não aparecia na captura e vazava entre fatias. rm=True troca resto de rodada caída.
    common = dict(cls=DockerSta, network_mode="none", publish_all_ports=False, rm=True)
    node_sysctls = dict(kv.split("=", 1) for kv in NODE_SYSCTLS.split() if "=" in kv)

    broker_img = {"xrce": "d2/broker_xrce_wifi", "zenoh": "d2/broker_zenoh_wifi"}[PROTO]
    if BROKER_WIRED:
        # host Docker (sem rádio), mesma imagem, IP, MAC, CPU e volume da estação-broker da v5.
        # O enlace com fio até o AP é criado junto com os enlaces sem fio (abaixo).
        from containernet.node import Docker
        broker = net.addDocker(nm("broker"), cls=Docker, dimage=broker_img,
                               ip="%s/24" % BROKER_IP, mac=M("01:01"),
                               cpu_shares=(40 if NNODES <= 3 else 20 * NNODES),
                               volumes=["%s:/cap" % CAPDIR],
                               network_mode="none", publish_all_ports=False, rm=True)
        log("*** broker CABEADO ao AP (BROKER_WIRED=1): host Docker, captura na interface com fio")
    else:
        broker = net.addStation(nm("broker"), dimage=broker_img,
                                ip="%s/24" % BROKER_IP, mac=M("01:01"),
                                position="50,48,0", cpu_shares=(40 if NNODES <= 3 else 20 * NNODES),
                                volumes=["%s:/cap" % CAPDIR], **common)

    node_img = {"xrce": "d2/node_xrce", "zenoh": "d2/node_zenohpico"}[PROTO]
    nodes = []
    for i, oct_ in enumerate(OCTS, start=1):
        tr = os.path.join(TRACES, "node%d.csv" % ((i - 1) % 4 + 1))
        if PROTO == "xrce":
            e = {"NODE_ID": str(i), "AGENT_IP": BROKER_IP, "AGENT_PORT": "8888", "TIME_SCALE": str(K)}
        else:
            e = {"NODE_ID": str(i), "ROUTER_IP": BROKER_IP, "ZENOH_PORT": "7447", "TIME_SCALE": str(K)}
        # paridade de tamanho: sem a opção de timestamp TCP nos nós (o lwIP do ESP32 não usa).
        # Tem de ser na CRIAÇÃO do contêiner: `sysctl -w` dentro dele não tem efeito (/proc/sys ro).
        n = net.addStation(nm("node%d" % i), dimage=node_img,
                           ip="%s.%d/24" % (IPB, oct_), mac=M("02:%02x" % i),
                           position=_ring_pos(i, NNODES), cpu_shares=20,
                           environment=e, volumes=["%s:/trace.csv:ro" % tr],
                           sysctls=node_sysctls, **common)
        nodes.append(n)

    att_env = {"IFACE": nm("attacker") + "-wlan0"}
    for _k in ("PROTO_EGRESS_RATES", "PROTO_NO_SKIP", "PROTO_NO_CAPS", "ONLY_ROTULOS", "SKIP_ROTULOS",
               "DISCPOISON_NO_RESPONDER"):
        if env(_k) is not None: att_env[_k] = env(_k)
    att = net.addStation(nm("attacker"), dimage=env("ATTACKER_IMAGE", "d2/attacker"),
                         ip="%s/24" % ATT_IP, mac=M("03:02"),
                         position="58,42,0", cpu_shares=40,
                         environment=att_env,
                         volumes=["%s:/campaigns:ro" % CAMPDIR, "%s:/labels" % LABDIR], **common)

    if WIFI_MEDIUM == "interference":
        net.setPropagationModel(model="logDistance", exp=WIFI_EXP)

    allsta = [broker] + nodes + [att]
    # estações com rádio (associação, reassociação, enlace). Sem BROKER_WIRED = allsta.
    wsta = (nodes + [att]) if BROKER_WIRED else allsta
    ap_port = None                      # porta da OVS do AP do lado do cabo (BROKER_WIRED)
    lock = open(LOCK_PATH, "w")
    log("*** aguardando a vez de subir os rádios (lock global)...")
    fcntl.flock(lock, fcntl.LOCK_EX)
    try:
        log("*** configureWifiNodes")
        net.configureWifiNodes()
        STATE["radios"] = own_phys()
        for s in wsta:
            if WIFI_MEDIUM == "error_prob" and WIFI_ERROR_PROB > 0:
                net.addLink(s, ap, error_prob=WIFI_ERROR_PROB)
            else:
                net.addLink(s, ap)
        if BROKER_WIRED:
            # veth broker <-> porta da OVS do AP. O Containernet troca o wmediumd por TCLink num enlace
            # que não é estação<->AP; sem bw/delay/loss o TCLink não instala qdisc (veth puro).
            bl = net.addLink(broker, ap, addr1=M("01:01"))
            ap_port = bl.intf2.name
            STATE.update(broker_if=bl.intf1.name, ap_port=ap_port)
            try:                        # já aqui, antes de a porta subir (ND/MLD/RS saem logo no up)
                with open("/proc/sys/net/ipv6/conf/%s/disable_ipv6" % ap_port, "w") as f:
                    f.write("1")
            except OSError:
                pass
        log("*** build + AP start")
        net.build()
        ap.start([])
        if BROKER_WIRED:
            # garante a porta com fio na bridge (o attach antes do build não acha a bridge) e confere
            run("ovs-vsctl --may-exist add-port %s %s" % (AP_NAME, ap_port))
            ports = subprocess.run(["ovs-vsctl", "list-ports", AP_NAME], capture_output=True,
                                   text=True).stdout.split()
            log("*** portas da bridge %s: %s" % (AP_NAME, " ".join(ports)))
            if ap_port not in ports or (AP_NAME + "-wlan1") not in ports:
                log("!!! BROKER_WIRED: a bridge do AP não tem a porta com fio e a wlan — abortando")
                sys.exit(9)
            run("ip link set %s up" % ap_port)
            run("ethtool -K %s tx off rx off gso off gro off tso off lro off 2>/dev/null || true" % ap_port)
            # o Containernet põe IP/MAC no host Docker mas deixa a interface DOWN (a imagem não tem
            # ifconfig; visto na sanidade de 11/12): sobe aqui e confere as duas pontas
            bif = iface_of(broker)
            broker.cmd("ip link set %s up" % bif)
            for _ in range(20):
                if broker.cmd("cat /sys/class/net/%s/operstate" % bif).strip() == "up":
                    break
                time.sleep(0.25)
            st_b = broker.cmd("cat /sys/class/net/%s/operstate" % bif).strip()
            try:
                st_a = open("/sys/class/net/%s/operstate" % ap_port).read().strip()
            except OSError:
                st_a = "?"
            log("*** cabo: %s=%s, %s=%s" % (bif, st_b, ap_port, st_a))
            if st_b != "up" or st_a != "up":
                log("!!! BROKER_WIRED: enlace com fio não subiu — abortando")
                sys.exit(9)
        # o host não deve falar na BSS: sem IPv6 (ND/MLD) na bridge do AP nem na wlan do AP
        # (nem na porta do cabo, com BROKER_WIRED: ela daria ND/MLD com MAC aleatório no pcap do broker)
        for ifc in (AP_NAME, AP_NAME + "-wlan1") + ((ap_port,) if ap_port else ()):
            try:
                with open("/proc/sys/net/ipv6/conf/%s/disable_ipv6" % ifc, "w") as f:
                    f.write("1")
            except OSError:
                pass
        try:
            STATE["ap_mac"] = open("/sys/class/net/%s-wlan1/address" % AP_NAME).read().strip()
        except OSError:
            pass
        log("*** aguardando associação das estações...")
        faltam = wait_assoc(wsta, timeout=max(90, 20 * NNODES))
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
    if faltam:
        log("!!! não associaram: %s — abortando a fatia" % [n.name for n in faltam])
        sys.exit(2)
    # REASSOCIAÇÃO AUTOMÁTICA (como ESP32/Pi reais, que reconectam sozinhos): sem wpa_supplicant, uma
    # estação que perde a associação (perda de beacons sob inundação) ficava fora até o fim da fatia
    # — foi o que invalidou a contenção do Zenoh em 05/12. Cada estação vigia o próprio enlace a cada
    # 2 s e refaz o connect pelo SSID da fatia; cada reconexão fica em /var/log/reassoc.log.
    if env("REASSOC", "1") == "1":
        for n in wsta:
            n.cmd("(while true; do iw dev %s link 2>/dev/null | grep -q 'Connected to' || "
                  "{ echo \"reassoc $(date -u +%%H:%%M:%%S)\" >>/var/log/reassoc.log; "
                  "iw dev %s connect %s >/dev/null 2>&1; }; sleep 2; done) >/dev/null 2>&1 &"
                  % (iface_of(n), iface_of(n), SSID))
        log("*** reassociação automática ligada nas %d estações (vigia de 2 s)" % len(wsta))
    if WIFI_MEDIUM in ("interference", "error_prob"):
        err = check_medium()
        if err:
            log("!!! meio sem fio da fatia inválido: %s — abortando" % err)
            sys.exit(3)
        log("*** meio: wmediumd pid %s no netns %s (%s)" % (STATE["wmediumd_pid"], NS, STATE["wmediumd_ns"]))
        threading.Thread(target=watchdog, daemon=True).start()
    save_state()

    for s in allsta:
        ifc = iface_of(s)
        # checksums corretos no pcap (offload desligado), como no node_zenoh do bridge
        s.cmd("ethtool -K %s tx off rx off gso off gro off tso off lro off 2>/dev/null || true" % ifc)
        # multicast pelo Wi-Fi (no D1 só existe a wlan0)
        s.cmd("ip route replace 224.0.0.0/4 dev %s" % ifc)
    for n in nodes:
        for k, v in node_sysctls.items():
            got = n.cmd("cat /proc/sys/%s 2>/dev/null" % k.replace(".", "/")).strip()
            if got != v:
                log("!!! sysctl %s=%s NÃO aplicado em %s (valor %r) — abortando" % (k, v, n.name, got))
                sys.exit(4)
    # BSSs que o broker enxerga: com o meio isolado, só a desta fatia (broker no cabo: olha o atacante)
    olho = att if BROKER_WIRED else broker
    seen = [l.split("SSID:", 1)[1].strip() for l in
            olho.cmd("iw dev %s scan dump 2>/dev/null" % iface_of(olho)).split("\n") if "SSID:" in l]
    log("*** SSIDs visíveis no %s: %s" % ("atacante" if BROKER_WIRED else "broker", seen or "(cache de scan vazio)"))
    if [s for s in seen if s and s != SSID]:
        log("!!! o %s enxerga BSS de OUTRA fatia — meio NÃO isolado — abortando"
            % ("atacante" if BROKER_WIRED else "broker"))
        sys.exit(5)
    if BROKER_WIRED:
        import re as _re                # o `ip` da imagem do zenohd colore a saída: tira os códigos ANSI do log
        log("   enlace %-10s cabo %s <-> %s (%s)" % (broker.name, iface_of(broker), ap_port,
            _re.sub(r"\x1b\[[0-9;]*m", "", broker.cmd("ip -br link show dev %s" % iface_of(broker))).strip()))
    for s in wsta:
        lk = s.cmd("iw dev %s link 2>/dev/null" % iface_of(s))
        sig = [l.strip() for l in lk.split("\n") if "signal" in l or "tx bitrate" in l]
        log("   enlace %-10s %s" % (s.name, " | ".join(sig)))

    if BROKER_IP2_OCT:
        ip2 = "%s.%s" % (IPB, BROKER_IP2_OCT)
        broker.cmd("ip addr add %s/24 dev %s" % (ip2, iface_of(broker)))
        log("*** broker com segundo IPv4 %s: %s" % (ip2, broker.cmd("ip -4 -o addr show dev %s" % iface_of(broker)).strip().replace("\n", " | ")))

    # ---- broker: serviço + (zenoh) sink ----
    if PROTO == "xrce":
        if BROKER_MACHINE_ID:
            broker.cmd("echo %s > /etc/machine-id" % BROKER_MACHINE_ID)
        if BROKER_MIN_PID:
            broker.cmd("while [ $(sh -c 'echo $$') -lt %d ]; do :; done" % BROKER_MIN_PID)
        if BROKER_MACHINE_ID or BROKER_MIN_PID:
            log("*** broker: machine-id=%s, próximo PID >= %s" % (broker.cmd("cat /etc/machine-id").strip() or "(vazio)",
                                                                  broker.cmd("sh -c 'echo $$'").strip()))
        broker.cmd("(c=0; while true; do c=$((c+1)); echo \"start $c $(date -u +%H:%M:%S)\" >>/var/log/agent.sup; "
                   "MicroXRCEAgent udp4 -p 8888 >>/var/log/agent.log 2>&1; "
                   "echo \"exit $c rc=$? $(date -u +%H:%M:%S)\" >>/var/log/agent.sup; sleep 0.5; done) &")
    else:
        zl = "-l tcp/0.0.0.0:7447" + ("" if not ZENOH_UDP else " -l udp/0.0.0.0:7447")
        lease_ms = max(1, round(10000 / K))
        broker.cmd("(c=0; while true; do c=$((c+1)); echo \"start $c $(date -u +%%H:%%M:%%S)\" >>/var/log/zenohd.sup; "
                   "zenohd %s --cfg 'transport/link/tx/lease:%d' >>/var/log/zenohd.log 2>&1; "
                   "echo \"exit $c rc=$? $(date -u +%%H:%%M:%%S)\" >>/var/log/zenohd.sup; sleep 0.5; done) &" % (zl, lease_ms))
        time.sleep(2)
        broker.cmd("python3 -u /zenoh_sink.py --router tcp/127.0.0.1:7447 --key testbed/telemetry "
                   "--csv /cap/%s-sink.csv >/var/log/sink.log 2>&1 &" % PROTO)
    if BROKER_LISTEN_TCP:
        # B7: listener bobo (aceita e fecha) nas portas do Pi do D1; sobe antes do tcpdump e não envia
        # nada sozinho, então o pcap só o vê quando alguém conecta (o Scan). Supervisionado como o Agent.
        import base64 as _b64
        _src = ("import socket, threading, time\n"
                "def hold(c):\n"
                "    try:\n"
                "        while c.recv(4096): pass\n"
                "    except Exception: pass\n"
                "    c.close()\n"
                "def srv(p):\n"
                "    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                "    s.bind(('0.0.0.0', p)); s.listen(1024)\n"
                "    while True:\n"
                "        c, _ = s.accept(); threading.Thread(target=hold, args=(c,), daemon=True).start()\n"
                "for p in %r: threading.Thread(target=srv, args=(p,), daemon=True).start()\n"
                "time.sleep(10**7)\n" % (tuple(BROKER_LISTEN_TCP),))
        _enc = _b64.b64encode(_src.encode()).decode()
        broker.cmd("(while true; do echo \"start $(date -u +%%H:%%M:%%S)\" >>/var/log/listen.sup; "
                   "python3 -c \"import base64;exec(base64.b64decode('%s'))\" >>/var/log/listen.log 2>&1; "
                   "sleep 1; done) &" % _enc)
        time.sleep(1)
        _ss = broker.cmd("ss -ltnH 2>/dev/null | awk '{print $4}' | tr '\\n' ' '").strip()
        _ok = all((":%d" % p) in _ss for p in BROKER_LISTEN_TCP)
        log("*** broker: TCP %s abertas (BROKER_LISTEN_TCP, listener que aceita e fecha) — ss: %s%s"
            % (",".join(map(str, BROKER_LISTEN_TCP)), _ss or "(ss vazio)", "" if _ok else "  !!! FALTA PORTA"))
    time.sleep(3)

    # ---- captura na wlan do broker (= wlan0 do Pi); com BROKER_WIRED, na interface com fio (= eth0 do Pi) ----
    cap_if = iface_of(broker)
    pcap = "/cap/%s.pcap" % PROTO
    log("*** captura em %s -> %s" % (cap_if, pcap))
    broker.cmd("tcpdump -i %s -n -B 32768 -w %s >/cap/tcpdump-%s.log 2>&1 & echo $! > /tmp/cap.pid"
               % (cap_if, pcap, PROTO))
    time.sleep(2)

    # ---- DHCP como a captura do D1 enxerga: ACK do roteador (.1 = o AP) em broadcast a cada
    #      lease/2 por cliente (nós + atacante), quadro idêntico de 310 B. Ver dhcp_router.py. ----
    if DHCP:
        run("ip link set %s up 2>/dev/null" % AP_NAME)
        cl = ["%s.%d,%s" % (IPB, o, M("02:%02x" % i)) for i, o in enumerate(OCTS, start=1)]
        cl.append("%s,%s" % (ATT_IP, M("03:02")))
        cmd = [sys.executable, os.path.join(HERE, "dhcp_router.py"), "--iface", AP_NAME,
               "--router-ip", "%s.1" % IPB, "--router-mac", M("00:01"),
               "--lease", str(DHCP_LEASE), "--seed", str(SID + 1)]
        for c in cl:
            cmd += ["--client", c]
        _helpers.append(subprocess.Popen(cmd, stdout=open(os.path.join(RUNDIR, "dhcp_router.log"), "w"),
                                         stderr=subprocess.STDOUT))
        log("*** DHCP: ACK do roteador %s.1 em broadcast a cada %gs por cliente (%d clientes)"
            % (IPB, DHCP_LEASE / 2.0, len(cl)))

    # ---- nós: processo espelho ----
    mirror = {"xrce": "mirror_xrce", "zenoh": "mirror_zenoh"}[PROTO]
    # 18/12/2026 (D3-100): o mirror_xrce sai (exit 1) após 300 s sem Agent esperando o restart do
    # contêiner, como a placa física que reinicia; no Mininet-WiFi nada o relançava e o nó ficava
    # morto até o fim da fatia (com 100 nós, 23–37 % dos nós por fatia). MIRROR_RESPAWN=1 (padrão no
    # XRCE) relança o espelho 1 s depois e marca "[respawn]" no mirror.log. Zenoh inalterado.
    respawn = os.environ.get("MIRROR_RESPAWN", "1" if PROTO == "xrce" else "0") == "1"
    for n in nodes:
        if respawn:
            n.cmd("sh -c 'while :; do %s; rc=$?; echo \"[respawn] $(date -u +%%FT%%T) rc=$rc\"; sleep 1; done' "
                  ">/var/log/mirror.log 2>&1 &" % mirror)
        else:
            n.cmd("%s >/var/log/mirror.log 2>&1 &" % mirror)
    log("*** espelho com respawn: %s" % respawn)
    log("*** %d nós publicando" % len(nodes))
    time.sleep(3)

    # ---- barreira: T0 comum a todas as fatias do lote, marcado quando todas estão prontas ----
    if not CAMPAIGN:
        t0 = T0
        if GO_FILE:
            mark("READY", "pronta %s UTC" % utcnow())
            log("*** fatia pronta — aguardando a barreira (%s)..." % GO_FILE)
            t_wait = time.time()
            while not (os.path.exists(GO_FILE) and os.path.getsize(GO_FILE) > 0):
                if time.time() - t_wait > 3600:
                    log("!!! barreira não chegou em 1 h — abortando"); sys.exit(6)
                time.sleep(2)
            t0 = open(GO_FILE).read().strip()
        CAMPAIGN = gen_campaign(t0)
        log("*** campanha (T0=%s UTC, fatia %s): %s" % (t0, SLICE, CAMPAIGN))
    cfg = yaml.safe_load(open(CAMPAIGN))
    if float(cfg.get("time_scale", 1) or 1) != K:
        log("!!! time_scale da campanha difere do usado para subir os nós — abortando"); sys.exit(7)
    tend = cfg.get("t_end_real")
    campbase = os.path.basename(CAMPAIGN)

    # ---- atacante: orquestrador (mesmo do D1/D2 bridge), em segundo plano no contêiner; a saída
    #      vai para o volume de rótulos e o fim é sinalizado por um arquivo .rc ----
    labels = "/labels/labels-%s-emu.csv" % PROTO
    orc_log = os.path.join(LABDIR, "orchestrator-%s.log" % PROTO)
    orc_rc = os.path.join(LABDIR, "orchestrator-%s.rc" % PROTO)
    for f in (os.path.join(LABDIR, "labels-%s-emu.csv" % PROTO), orc_log, orc_rc):
        try:
            os.remove(f)
        except OSError:
            pass
    pilot = (" --pilot --pilot-min %s" % PILOT_MIN) if PILOT else ""
    log("*** atacante orquestrando a campanha...")
    att.cmd("(python3 -u /opt/orchestrator_emu.py /campaigns/%s --labels %s%s "
            ">/labels/orchestrator-%s.log 2>&1; echo $? >/labels/orchestrator-%s.rc) &"
            % (campbase, labels, pilot, PROTO, PROTO))
    # DiscoveryPoison (XRCE) é REATIVO: o atacante só responde a quem sondar a 7400. No físico
    # (run6-dp) o broker sondava .102:7400 (~50 sondas/janela, portas efêmeras). Reproduzimos isso
    # com uma sonda no broker, nas janelas da classe, para a superfície ser a MESMA do D1 (7400),
    # e não a 8888 que o bridge registrou. Só roda se a campanha tiver a classe.
    prober = os.path.join(HERE, "discpoison_prober.py")
    if PROTO == "xrce" and os.path.exists(prober) \
            and "DiscoveryPoison" in open(CAMPAIGN).read():
        shutil.copyfile(prober, os.path.join(CAPDIR, "discpoison_prober.py"))
        # v6 (c3-discpoison): com DISCPOISON_NO_RESPONDER ligado (o atacante fica mudo na 7400), a
        # sonda vai no modo --fisico (payload RTPS de 28 B do run6-dp, quadro de 70 B, só envio).
        # Sem a variável (ou com "0"), a linha de comando é a da v5.
        dp_fis = env("DISCPOISON_NO_RESPONDER", "") not in ("", "0")
        broker.cmd("python3 -u /cap/discpoison_prober.py --campaign /cap/%s.campaign.yaml "
                   "--attacker %s --port 7400%s%s >/var/log/prober.log 2>&1 &"
                   % (PROTO, ATT_IP, " --pilot" if PILOT else "", " --fisico" if dp_fis else ""))
        log("*** sonda de DiscoveryPoison no broker -> %s:7400 nas janelas da classe%s"
            % (ATT_IP, " (modo físico: 70 B, só envio; atacante mudo)" if dp_fis else ""))
    df_thr = None
    if DF_DOWNLINK:
        df_thr = threading.Thread(target=df_downlink, daemon=True,
                                  args=(orc_log, [M("02:%02x" % i) for i in _df_node_ids()]))
        df_thr.start()
        log("*** DF_DOWNLINK=%s: atraso de descida AP->nós nas janelas de discovery_flood" % DF_DOWNLINK)
    last_health = 0
    while not os.path.exists(orc_rc):
        time.sleep(5)
        if time.time() - last_health > 600:
            last_health = time.time()
            st = []
            for s in [broker] + nodes:
                if BROKER_WIRED and s is broker:
                    st.append("%s=cabo" % s.name); continue
                lk = s.cmd("iw dev %s link 2>/dev/null" % iface_of(s))
                sg = [l.split(":", 1)[1].strip() for l in lk.split("\n") if "signal" in l]
                st.append("%s=%s" % (s.name, sg[0] if sg else "DESASSOCIADA"))
            with open(os.path.join(RUNDIR, "health.log"), "a") as f:
                f.write("%s %s\n" % (utcnow(), " ".join(st)))
    if df_thr:
        _df_done.set(); df_thr.join(10)
    log("*** orquestrador terminou (rc=%s)" % open(orc_rc).read().strip())
    try:
        log("".join(open(orc_log, errors="replace").readlines()[-12:]))
    except OSError:
        pass

    # ---- benigno até o fim do trecho (como o D1 captura o período inteiro) ----
    if tend and not PILOT:
        try:
            te = datetime.datetime.strptime(tend, "%Y-%m-%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc)
            w = max(0, int(te.timestamp() - time.time()))
            if w:
                log("*** benigno até o fim do trecho (%s UTC, %ds)..." % (tend, w))
                time.sleep(w)
        except Exception as e:
            log("   aviso: não consegui calcular t_end_real (%s)" % e)

    # ---- encerra a captura esperando o tcpdump gravar o buffer ----
    broker.cmd("cp /var/log/agent.sup /var/log/zenohd.sup /cap/ 2>/dev/null; true")  # contadores p/ o aceite
    try:
        rc_ = ["%s=%s" % (n.name, (n.cmd("grep -c reassoc /var/log/reassoc.log 2>/dev/null || echo 0").strip().split("\n")[-1]))
               for n in ([broker] + nodes + [att])]
        log("*** reassociações por estação: %s" % " ".join(rc_))
        with open(os.path.join(RUNDIR, "reassoc.log"), "w") as f: f.write(" ".join(rc_) + "\n")
    except Exception as e:
        log("   aviso: contagem de reassociações falhou (%s)" % e)
    log("*** parando captura...")
    broker.cmd("kill -INT $(cat /tmp/cap.pid) 2>/dev/null; "
               "for i in $(seq 120); do kill -0 $(cat /tmp/cap.pid) 2>/dev/null || break; sleep 1; done")
    try:
        log(open(os.path.join(CAPDIR, "tcpdump-%s.log" % PROTO), errors="replace").read().strip())
    except OSError:
        pass
    log("*** PCAP:    %s/%s.pcap" % (CAPDIR, PROTO))
    log("*** RÓTULOS: %s/labels-%s-emu.csv" % (LABDIR, PROTO))
    if os.path.exists(os.path.join(RUNDIR, "INVALID")):
        log("!!! fatia marcada INVALID (ver arquivo)"); sys.exit(8)
    log("*** FATIA OK")


def _sig(signum, frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGHUP, _sig)
    rc = 0
    try:
        main()
    except SystemExit as e:
        rc = e.code if isinstance(e.code, int) else 1
    except KeyboardInterrupt:
        rc = 130
    except BaseException:
        traceback.print_exc()
        rc = 1
    finally:
        try:
            teardown()
        except BaseException:
            traceback.print_exc()
    sys.exit(rc)
