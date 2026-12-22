#!/usr/bin/env python3
# =====================================================================
# Sanidade do Wi-Fi emulado (Mininet-WiFi + Containernet) — RODAR NA VPS, com sudo.
# Valida, em etapas, o que o port do D2 (topo_wifi.py) vai depender, ANTES de investir nele.
# Cada etapa imprime "PASS <etapa>" ou "FAIL <etapa>: <motivo>" e sai 0/1.
#
#   sudo python3 sanity_wifi.py --stage {native|docker|medium|exec|wired} [--image d2/node_zenohpico]
#
# native : AP + 2 estações nativas, associação + ping  -> prova hwsim/mininet-wifi
# docker : AP + 2 estações DockerSta, associação + ping -> prova Containernet+wifi (DockerSta)
# medium : + wmediumd error_prob + posições             -> prova o meio com perda
# exec   : + volume + env + processo exec na estação     -> prova o que o topo precisa dos nós
# wired  : (v6, c5) AP + 1 estação DockerSta + 1 host Docker CABEADO ao AP (veth na OVS), meio
#          wmediumd interference como o topo_wifi.py -> prova o BROKER_WIRED=1: porta na bridge,
#          ping estação<->host e multicast do ar chegando ao cabo (tcpdump no host com fio)
#
# API confirmada em ramonfontes/containernet (containernet_wifi.py) e intrig-unicamp/mininet-wifi
# (wmediumd_error_prob.py, position.py).
# =====================================================================
import sys, argparse, traceback

def log(*a): print(*a, flush=True)

def iface_of(sta):
    # nome da interface wlan da estação (ex.: sta1-wlan0); tenta atributos, cai no padrão.
    try:
        for i in sta.wintfs.values():
            return i.name
    except Exception:
        pass
    return "%s-wlan0" % sta.name

def associated(sta):
    out = sta.cmd("iw dev %s link 2>/dev/null" % iface_of(sta))
    return "Connected to" in out, out.strip()

def run(stage, image):
    from containernet.net import Containernet
    from containernet.node import DockerSta
    from mininet.log import setLogLevel
    setLogLevel("info")

    kwargs = {}
    use_medium = stage == "medium"
    if use_medium:
        from mn_wifi.link import wmediumd
        from mn_wifi.wmediumdConnector import error_prob
        kwargs = dict(link=wmediumd, wmediumd_mode=error_prob)
    if stage == "wired":
        return run_wired(image)

    net = Containernet(**kwargs)

    def add_sta(name, ip, mac, pos):
        common = dict(ip=ip, mac=mac)
        if stage != "native":
            common.update(cls=DockerSta, dimage=image, cpu_shares=20)
        if stage == "exec":
            common.update(environment={"SANITY_ENV": "ok-%s" % name},
                          volumes=["/etc/hostname:/mnt/host_marker:ro"])
        if use_medium:
            common.update(position=pos)
        return net.addStation(name, **common)

    log("*** criando AP + estações (etapa=%s, imagem=%s)" % (stage, image if stage != "native" else "-"))
    sta1 = add_sta("sta1", "10.0.0.1/24", "00:02:00:00:00:01", "10,20,0")
    sta2 = add_sta("sta2", "10.0.0.2/24", "00:02:00:00:00:02", "20,30,0")
    ap_kw = dict(ssid="sanity-ssid", mode="g", channel="1", failMode="standalone")
    if use_medium:
        ap_kw["position"] = "15,25,0"
    ap1 = net.addAccessPoint("ap1", **ap_kw)

    if use_medium:
        net.setPropagationModel(model="logDistance", exp=4)

    log("*** configurando nós wifi")
    net.configureWifiNodes()

    log("*** criando enlaces")
    if use_medium:
        net.addLink(sta1, ap1, error_prob=0.05)
        net.addLink(sta2, ap1, error_prob=0.05)
    else:
        net.addLink(sta1, ap1)
        net.addLink(sta2, ap1)

    log("*** subindo a rede")
    net.build()
    ap1.start([])

    # a associação no hwsim leva ~7 s (medido na VPS, kernel 7.3.6): espera com poll, até 30 s
    ASSOC_TIMEOUT = 30
    import time
    t0 = time.time(); a1 = a2 = False; o1 = o2 = ""
    while time.time() - t0 < ASSOC_TIMEOUT:
        a1, o1 = associated(sta1); a2, o2 = associated(sta2)
        if a1 and a2: break
        time.sleep(1)
    log("*** assoc sta1=%s | sta2=%s (em %.1fs)" % (a1, a2, time.time() - t0))
    if not (a1 and a2):
        raise RuntimeError("estação não associou ao AP\n sta1: %s\n sta2: %s" % (o1, o2))

    if stage == "exec":
        env = sta1.cmd("echo $SANITY_ENV").strip()
        vol = sta1.cmd("cat /mnt/host_marker 2>&1").strip()
        proc = sta1.cmd("(sleep 30 &) ; echo started").strip()
        log("*** env=%r volume=%r exec=%r" % (env, vol, proc))
        if "ok-sta1" not in env:
            raise RuntimeError("variável de ambiente não chegou na estação (env=%r)" % env)
        if not vol or "No such" in vol:
            raise RuntimeError("volume não montado na estação (marker=%r)" % vol)

    log("*** ping sta1 -> sta2")
    loss = net.ping([sta1, sta2])
    log("*** perda no ping = %s%%" % loss)
    net.stop()
    if loss >= 100:
        raise RuntimeError("ping 100%% de perda (sem conectividade L3)")
    return loss

def run_wired(image, wired_image=None):
    "Etapa wired (v6, c5): o que o topo_wifi.py faz com BROKER_WIRED=1, em miniatura."
    import time, subprocess
    from containernet.net import Containernet
    from containernet.node import DockerSta, Docker
    from mn_wifi.link import wmediumd
    from mn_wifi.wmediumdConnector import interference
    from mininet.log import setLogLevel
    setLogLevel("info")
    wired_image = wired_image or WIRED_IMAGE
    net = Containernet(link=wmediumd, wmediumd_mode=interference, noise_th=-91, fading_cof=3)
    log("*** etapa wired: sta1 (%s, Wi-Fi) + h1 (%s, cabo)" % (image, wired_image))
    ap1 = net.addAccessPoint("ap1", ssid="sanity-ssid", mode="g", channel="1",
                             failMode="standalone", position="50,50,0")
    sta1 = net.addStation("sta1", cls=DockerSta, dimage=image, ip="10.0.0.1/24",
                          mac="00:02:00:00:00:01", position="56,53,0", cpu_shares=20,
                          network_mode="none", publish_all_ports=False, rm=True)
    h1 = net.addDocker("h1", cls=Docker, dimage=wired_image, ip="10.0.0.101/24",
                       mac="00:02:00:00:01:01", cpu_shares=20,
                       network_mode="none", publish_all_ports=False, rm=True)
    net.setPropagationModel(model="logDistance", exp=3.5)
    net.configureWifiNodes()
    net.addLink(sta1, ap1)
    bl = net.addLink(h1, ap1, addr1="00:02:00:00:01:01")
    log("*** enlace com fio: %s <-> %s (%s)" % (bl.intf1.name, bl.intf2.name, type(bl).__name__))
    net.build()
    ap1.start([])
    subprocess.call(["ovs-vsctl", "--may-exist", "add-port", "ap1", bl.intf2.name])
    subprocess.call(["ip", "link", "set", bl.intf2.name, "up"])
    h1.cmd("ip link set %s up" % bl.intf1.name)   # o Containernet deixa a interface do host Docker DOWN
    ports = subprocess.run(["ovs-vsctl", "list-ports", "ap1"], capture_output=True, text=True).stdout.split()
    log("*** portas da bridge ap1: %s" % ports)
    try:
        if bl.intf2.name not in ports or "ap1-wlan1" not in ports:
            raise RuntimeError("bridge do AP sem a porta com fio ou sem a wlan: %s" % ports)
        if hasattr(h1, "wintfs"):
            raise RuntimeError("o host com fio tem wintfs (era para ser Host, não Station)")
        t0 = time.time(); a1 = False; o1 = ""
        while time.time() - t0 < 30:
            a1, o1 = associated(sta1)
            if a1: break
            time.sleep(1)
        log("*** assoc sta1=%s (em %.1fs)" % (a1, time.time() - t0))
        if not a1:
            raise RuntimeError("sta1 não associou: %s" % o1)
        hif = bl.intf1.name
        op = h1.cmd("cat /sys/class/net/%s/operstate" % hif).strip()
        log("*** h1: %s operstate=%s" % (hif, op))
        if op != "up":
            raise RuntimeError("interface com fio do host não subiu (%s)" % op)
        log("*** ping unicast sta1 -> h1: %s" % sta1.cmd("ping -c 3 -W 1 10.0.0.101 2>&1 | tail -2 | head -1").strip())
        mac = h1.cmd("cat /sys/class/net/%s/address" % hif).strip()
        log("*** h1: interface %s mac %s ip %s" % (hif, mac, h1.cmd("ip -4 -o addr show dev %s" % hif).strip()))
        if mac != "00:02:00:00:01:01":
            raise RuntimeError("MAC do host com fio = %r" % mac)
        # multicast do ar chegando ao cabo (rota 224/4 nas duas pontas, como no topo)
        sta1.cmd("ip route replace 224.0.0.0/4 dev %s" % iface_of(sta1))
        h1.cmd("ip route replace 224.0.0.0/4 dev %s" % hif)
        h1.cmd("rm -f /tmp/mc.txt; (timeout 12 tcpdump -i %s -n -l 'dst net 224.0.0.0/4 and icmp' >/tmp/mc.txt 2>/dev/null &)" % hif)
        time.sleep(2)
        sta1.cmd("ping -c 4 -i 0.5 -t 2 239.255.0.1 >/dev/null 2>&1")
        time.sleep(11)
        mc = h1.cmd("grep -c 239.255.0.1 /tmp/mc.txt 2>/dev/null").strip().split("\n")[-1]
        log("*** multicast sta1 -> 239.255.0.1 visto no cabo: %s pacotes" % mc)
        if not mc.isdigit() or int(mc) < 1:
            raise RuntimeError("multicast do ar não chegou ao host com fio")
        log("*** ping sta1 <-> h1")
        loss = net.ping([sta1, h1])
        log("*** perda no ping = %s%%" % loss)
    finally:
        net.stop()
    if loss >= 100:
        raise RuntimeError("ping 100%% de perda (sem conectividade L3)")
    return loss

WIRED_IMAGE = "d2/broker_xrce_wifi"

def main():
    global WIRED_IMAGE
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", required=True, choices=["native", "docker", "medium", "exec", "wired"])
    ap.add_argument("--image", default="d2/node_zenohpico")
    ap.add_argument("--wired-image", default=WIRED_IMAGE, help="imagem do host com fio (etapa wired)")
    args = ap.parse_args()
    WIRED_IMAGE = args.wired_image
    try:
        loss = run(args.stage, args.image)
        log("PASS %s (perda ping=%s%%)" % (args.stage, loss))
        sys.exit(0)
    except Exception as e:
        log("".join(traceback.format_exc()))
        log("FAIL %s: %s" % (args.stage, e))
        # limpeza best-effort (mn deixa namespaces/processos se quebrar no meio)
        import os
        # limpeza restrita (máquina compartilhada): NUNCA `mn -c` — ver wifi_cleanup.sh
        os.system("bash %s/wifi_cleanup.sh >/dev/null 2>&1 || true" % os.path.dirname(os.path.abspath(__file__)))
        sys.exit(1)

if __name__ == "__main__":
    main()
