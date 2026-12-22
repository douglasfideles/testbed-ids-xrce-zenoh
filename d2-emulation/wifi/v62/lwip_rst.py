#!/usr/bin/env python3
"""v6.2 (ADENDO-v6.1 §27): fim de sessão do nó Zenoh como no ESP32 físico (pilha lwIP).

No físico (pcap do run7z; calibração no D1-v6) quem encerra a sessão é o broker, com RST; o nó não manda FIN nem RST,
continua mandando a fila (o broker responde RST a cada segmento) e, em ~28 % dos episódios, retransmite a janela
inteira (17 ou 19 segmentos) em rajadas no backoff do RTO, todas respondidas com RST. O zenoh-pico em contêiner usa
a pilha do Linux, que fecha com FIN/RST e aborta no primeiro RST. Este processo, no netns do nó, reproduz o físico:

 1. iptables do netns do nó: descarta FIN e RST do nó para broker:7447 (físico: 0 FIN e 3 RST do nó em 182 sessões).
 2. Guarda os últimos quadros de dados que o nó mandou ao broker, por porta de origem (AF_PACKET, saída).
 3. Vigia as conexões do nó com o broker (ss a cada 0,1 s). Quando uma sessão ESTAB sai de ESTAB (o zenoh-pico
    desistiu dela), é o "reset" do episódio:
    a. bloqueia SYN novo do nó para broker:7447;
    b. derruba a conexão no broker (nsenter no netns do broker, ss -K): o broker manda RST, como no físico;
    c. reenvia k quadros de dados guardados, um a cada ~50 ms (k = aglomerado_rst sorteado − 1); o broker, sem a
       conexão, responde RST a cada um;
    d. com probabilidade p_residuo, agenda as rajadas (n_rajadas, off_1a_s, entre_s, segs_rajada);
    e. libera o SYN: sem rajada, reconexao_sem_s depois do reset; com rajada, reconexao_apos_s depois da última.
 Todos os valores são sorteados das listas empíricas do D1-v6 (cal_lwip_rst.py), com semente por fatia e nó.

Uso (pelo topo_wifi da sombra v6.2): nsenter -t <pid do nó> -n python3 lwip_rst.py --iface <if> --broker <ip>
        --broker-pid <pid> --cal <json> --seed <n> --log <arquivo>
"""
import argparse
import os
import collections
import json
import random
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

ETH_P_ALL, PACKET_OUTGOING = 0x0003, 4
PORT = 7447
SYN_RULE = ["OUTPUT", "-p", "tcp", "-d", None, "--dport", str(PORT), "--tcp-flags", "SYN,ACK", "SYN", "-j", "DROP"]
FIN_RULES = [["OUTPUT", "-p", "tcp", "-d", None, "--dport", str(PORT), "--tcp-flags", f, f, "-j", "DROP"]
             for f in ("FIN", "RST")]


def ipt(op, rule, broker):
    r = [broker if x is None else x for x in rule]
    return subprocess.run(["iptables", op] + r, capture_output=True, text=True).returncode


class Injetor:
    def __init__(self, a):
        self.a = a
        self.cal = json.load(open(a.cal))
        self.rng = random.Random(a.seed)
        self.broker = a.broker
        self.frames = collections.defaultdict(lambda: collections.deque(maxlen=64))
        self.congelado = set()           # portas em episódio: não guardam mais quadros (os reenvios voltariam aqui)
        self.lock = threading.Lock()
        self.ocupado = False             # um episódio por vez (a sessão nova não sobe antes de liberar o SYN)
        self.hold = False
        self.out = open(a.log, "a")
        self.tx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        self.tx.bind((a.iface, 0))

    def log(self, **kw):
        kw["t"] = round(time.time(), 3)
        self.out.write(json.dumps(kw) + "\n")
        self.out.flush()

    # ---------- captura dos quadros de dados do nó para o broker
    def sniff(self):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        s.bind((self.a.iface, 0))
        bip = socket.inet_aton(self.broker)
        while True:
            fr, addr = s.recvfrom(65535)
            if addr[2] != PACKET_OUTGOING or len(fr) < 54 or fr[12:14] != b"\x08\x00":
                continue
            ihl = (fr[14] & 0x0F) * 4
            if fr[23] != 6 or fr[30:34] != bip:
                continue
            t = 14 + ihl
            sport, dport = struct.unpack("!HH", fr[t:t + 4])
            if dport != PORT:
                continue
            tot = struct.unpack("!H", fr[16:18])[0]
            doff = (fr[t + 12] >> 4) * 4
            if tot - ihl - doff <= 0:
                continue
            with self.lock:
                if sport not in self.congelado:
                    self.frames[sport].append(fr[:14 + tot])

    # ---------- estado das conexões do nó com o broker
    def estab(self):
        o = subprocess.run(["ss", "-Htn", "state", "established", "dst", self.broker, "dport", "=", f":{PORT}"],
                           capture_output=True, text=True).stdout
        ps = {}
        for ln in o.splitlines():
            c = ln.split()
            if len(c) >= 4:
                loc = c[2]
                ip, p = loc.rsplit(":", 1)
                ps[int(p)] = ip
        return ps

    def reenvia(self, fr_list, passo_s):
        for fr in fr_list:
            self.tx.send(fr)
            time.sleep(passo_s)

    def episodio(self, sport, nodeip):
        c, r = self.cal, self.rng
        t0 = time.time()
        with self.lock:
            self.congelado.add(sport)
            guard = list(self.frames.get(sport, []))
        ipt("-I", SYN_RULE, self.broker)
        self.hold = True
        ko = subprocess.run(["nsenter", "-t", str(self.a.broker_pid), "-n", "ss", "-K", "dst", nodeip,
                             "dport", "=", f":{sport}", "sport", "=", f":{PORT}"], capture_output=True, text=True)
        k = max(0, r.choice(c["aglomerado_rst"]) - 1)
        aglo = guard[-k:] if k else []
        self.reenvia(aglo, 0.05)
        rajadas = []
        if guard and r.random() < c["p_residuo"]:
            n = r.choice(c["n_rajadas"])
            t = r.choice(c["off_1a_s"])
            for i in range(n):
                if i:
                    t += r.choice(c["entre_s"])
                rajadas.append((round(t, 2), r.choice(c["segs_rajada"])))
        feitas = []
        for t, nseg in rajadas:
            espera = t0 + t - time.time()
            if espera > 0:
                time.sleep(espera)
            fr = guard[-nseg:]
            self.reenvia(fr, 0.0003)
            feitas.append(dict(t_s=t, segs=len(fr)))
        if rajadas:
            libera = time.time() + r.choice(c["reconexao_apos_s"])
        else:
            libera = t0 + r.choice(c["reconexao_sem_s"])
        espera = libera - time.time()
        if espera > 0:
            time.sleep(espera)
        ipt("-D", SYN_RULE, self.broker)
        self.hold = False
        self.log(ev="episodio", sport=sport, guardados=len(guard), ss_k_rc=ko.returncode,
                 ss_k=ko.stdout.strip().count("\n"), aglomerado=len(aglo), rajadas=feitas,
                 hold_s=round(time.time() - t0, 2))
        with self.lock:
            self.frames.pop(sport, None)
        self.ocupado = False

    def limpa(self, *_):
        for rl in FIN_RULES:
            while ipt("-D", rl, self.broker) == 0:
                pass
        while ipt("-D", SYN_RULE, self.broker) == 0:
            pass
        self.log(ev="fim")
        sys.exit(0)

    def run(self):
        for rl in FIN_RULES:
            ipt("-I", rl, self.broker)
        signal.signal(signal.SIGTERM, self.limpa)
        signal.signal(signal.SIGINT, self.limpa)
        self.log(ev="inicio", iface=self.a.iface, broker=self.broker, seed=self.a.seed, cal=self.a.cal,
                 episodios_cal=self.cal.get("episodios"), p_residuo=self.cal["p_residuo"])
        threading.Thread(target=self.sniff, daemon=True).start()
        antes = {}
        while True:
            agora = self.estab()
            if not self.ocupado:
                for sport, ip in antes.items():
                    if sport not in agora:
                        self.ocupado = True
                        threading.Thread(target=self.episodio, args=(sport, ip), daemon=True).start()
                        break
            antes = agora
            time.sleep(0.1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", required=True)
    ap.add_argument("--broker", required=True)
    ap.add_argument("--broker-pid", type=int, required=True)
    ap.add_argument("--cal", required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--log", required=True)
    a = ap.parse_args()
    # v6.2 r1/r2/r3 (ADENDO-v6.1 §27.6): deslocamento da semente por captura, para as réplicas não repetirem os sorteios
    a.seed += int(os.environ.get("LWIP_RST_SEED_OFF", "0"))
    Injetor(a).run()


if __name__ == "__main__":
    main()
