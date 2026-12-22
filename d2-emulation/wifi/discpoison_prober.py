#!/usr/bin/env python3
# Sonda de DiscoveryPoison (roda DENTRO do broker, origem .101). O ataque xrce-dds-discovery-poison
# é reativo: só responde a quem envia à sua porta 7400. No testbed físico (run6-dp) o broker sondava
# o atacante em .102:7400 com 50 datagramas curtos de portas efêmeras ao longo da janela (~118 s).
# Esta sonda recria ESSA superfície (porta 7400) para que a classe DiscoveryPoison seja comparável ao D1.
#
# v6 (c3-discpoison, 11/12/2026). Conferido byte a byte contra o pcap físico
# d1-physical/run6-xrce-dp/pcaps/cap_20261119-192247.pcap:
#   - as 50 sondas .101 -> .102:7400 são IDÊNTICAS: 28 B de payload UDP (quadro Ethernet de 70 B,
#     TTL 64, DF), 50 portas de origem distintas, espaçadas de 2,40 s (= 120 s / 50);
#     payload = cabeçalho RTPS 2.3 (vendor 01 0f) + guid-prefix 0x42 x 12 + 8 zeros:
#     525450530203010f 424242424242424242424242 0000000000000000
#   - o atacante NÃO respondia na 7400: 0 datagramas UDP saindo da 7400 e 48 ICMP port-unreachable
#     (quadros de 98 B) .102 -> .101. No dataset do D1: 50 fluxos pk=1, src2dst=70, dst2src=0.
#   A v5 mandava b"PROBE" (5 B -> quadro de 47 B) e fazia recvfrom; o responder do binário no
#   atacante emulado devolvia 64 B (quadro de 106 B): fluxos pk=2, 47 + 106 B. Diferente do físico.
#
# Modo --fisico (v6): payload físico de 28 B e SÓ ENVIO (sem recvfrom). Junto com
# DISCPOISON_NO_RESPONDER=1 no atacante (orchestrator_emu.py), o quadro de 70 B sai e só volta o
# ICMP, como no físico. O topo_wifi.py passa --fisico quando DISCPOISON_NO_RESPONDER está ligado.
# Sem --fisico/--payload-hex/--send-only, o comportamento é o da v5, linha por linha (aditivo).
import argparse, socket, time, datetime as dt, re, sys

# Payload físico (28 B) extraído de d1-physical/run6-xrce-dp (50/50 sondas idênticas).
PHYS_PAYLOAD_HEX = "525450530203010f4242424242424242424242420000000000000000"
V5_PAYLOAD = b"PROBE"

def load_windows(path):
    # Leitor mínimo da campanha (a imagem do broker NÃO tem PyYAML): cada janela começa em "- tipo:".
    wins, cur = [], None
    for ln in open(path, errors="replace"):
        if ln.startswith("- tipo:"):
            cur = {}; wins.append(cur); continue
        if cur is None: continue
        m = re.match(r"\s+(inicio|duracao_min|rotulo):\s*(.*?)\s*$", ln)
        if m: cur[m.group(1)] = m.group(2).strip("'\"")
    return wins

def parse(ts):
    return dt.datetime.strptime(str(ts), "%Y-%m-%d %H:%M:%S.%f" if "." in str(ts) else "%Y-%m-%d %H:%M:%S")

def probe_window(ip, port, dur_s, n=50, payload=V5_PAYLOAD, send_only=False):
    # n datagramas espaçados pela janela, cada um de uma porta de origem nova (socket novo = fluxo novo)
    gap = max(0.2, dur_s / max(1, n))
    sent = 0
    end = time.time() + dur_s
    while time.time() < end and sent < n:
        if send_only:
            # v6 --fisico: só envio, como no físico (o atacante não responde; volta só o ICMP).
            s = None
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.sendto(payload, (ip, port))
            except Exception as e:
                print("sonda erro:", e, flush=True)
            finally:
                if s is not None:
                    try: s.close()
                    except Exception: pass
        else:
            # caminho da v5 (sem mudança)
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(1.0)
                s.sendto(payload, (ip, port))        # v5: b"PROBE"; o servidor ecoa qualquer coisa
                try: s.recvfrom(256)                 # recebe a resposta (ou estoura o timeout)
                except socket.timeout: pass
                s.close()
            except Exception as e:
                print("sonda erro:", e, flush=True)
        sent += 1
        time.sleep(gap)
    if payload == V5_PAYLOAD and not send_only:
        print("janela: %d sondas -> %s:%d" % (sent, ip, port), flush=True)
    else:
        print("janela: %d sondas (%d B payload, %s) -> %s:%d" % (
            sent, len(payload), "so-envio" if send_only else "com recvfrom", ip, port), flush=True)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--campaign", required=True)
    ap.add_argument("--attacker", required=True)
    ap.add_argument("--port", type=int, default=7400)
    ap.add_argument("--n", type=int, default=50)
    ap.add_argument("--pilot", action="store_true", help="sem horários reais: sonda já, em sequência")
    # v6 (aditivo; sem estas opções = v5)
    ap.add_argument("--fisico", action="store_true",
                    help="v6: payload físico de 28 B do run6-dp + só envio (= --payload-hex <físico> --send-only)")
    ap.add_argument("--payload-hex", default=None, help="payload do datagrama em hex (padrão v5: b'PROBE')")
    ap.add_argument("--send-only", action="store_true", help="não faz recvfrom (o atacante não responde)")
    a = ap.parse_args()
    payload, send_only = V5_PAYLOAD, a.send_only
    if a.fisico:
        payload, send_only = bytes.fromhex(PHYS_PAYLOAD_HEX), True
    if a.payload_hex is not None:
        try:
            payload = bytes.fromhex(a.payload_hex.replace(" ", ""))
        except ValueError as e:
            print("payload-hex inválido (%s)" % e, flush=True); sys.exit(2)
    wins = [w for w in load_windows(a.campaign) if "DiscoveryPoison" in str(w.get("rotulo", ""))]
    if not wins:
        print("sem janelas de DiscoveryPoison na campanha", flush=True); return
    if payload == V5_PAYLOAD and not send_only:
        print("DiscoveryPoison: %d janela(s)" % len(wins), flush=True)
    else:
        print("DiscoveryPoison: %d janela(s), payload %d B, %s%s" % (
            len(wins), len(payload), "so-envio" if send_only else "com recvfrom",
            " (fisico run6-dp)" if a.fisico else ""), flush=True)
    for w in wins:
        dur = float(w.get("duracao_min", 2)) * 60
        if not a.pilot:
            t0 = parse(w["inicio"])
            wait = (t0 - dt.datetime.now()).total_seconds()
            if wait > 0:
                time.sleep(min(wait, dur + 3600))
        probe_window(a.attacker, a.port, dur, a.n, payload, send_only)

if __name__ == "__main__":
    main()
