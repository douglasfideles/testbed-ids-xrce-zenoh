#!/usr/bin/env python3
"""Subscriber ("sink") de telemetria Zenoh — mesmo script no D1 (Pi) e no D2 (container).

Por que existe: zenoh-pico 1.x (Z_FEATURE_INTEREST) e eclipse-zenoh só enviam um `put`
quando há subscriber casando com a keyexpr (write filter). Sem este sink, os nós Zenoh
não publicam nada e o benigno Zenoh vira só keepalive/declare.

Roda NO HOST DO BROKER, ligado ao router por localhost (client tcp/127.0.0.1:7447),
com scouting multicast desligado: o tráfego do sink fica no loopback e não entra no pcap.
D1: serviço systemd no Pi (services/zenoh-sink.service).
D2: container com --network container:<broker> (run_campaign.sh).

Também serve de verdade de campo da aplicação: grava, por minuto e por node_id, quantas
mensagens chegaram e o intervalo de seq (lacunas = perdas), em CSV.

Uso: zenoh_sink.py [--router tcp/127.0.0.1:7447] [--key testbed/telemetry] [--csv arquivo]
"""
import argparse, csv, os, struct, sys, threading, time
import zenoh

ap = argparse.ArgumentParser()
ap.add_argument("--router", default=os.environ.get("ZENOH_ROUTER", "tcp/127.0.0.1:7447"))
ap.add_argument("--key", default=os.environ.get("ZENOH_KEY", "testbed/telemetry"))
ap.add_argument("--csv", default=os.environ.get("SINK_CSV", ""))
args = ap.parse_args()

lock = threading.Lock()
stats = {}   # node_id -> [msgs, seq_min, seq_max]

def on_sample(sample):
    b = bytes(sample.payload.to_bytes())
    if len(b) < 24:
        return
    nid, seq = struct.unpack_from("<II", b, 0)
    with lock:
        s = stats.get(nid)
        if s is None:
            stats[nid] = [1, seq, seq]
        else:
            s[0] += 1
            if seq < s[1]: s[1] = seq
            if seq > s[2]: s[2] = seq

conf = zenoh.Config()
conf.insert_json5("mode", '"client"')
conf.insert_json5("connect/endpoints", '["%s"]' % args.router)
conf.insert_json5("scouting/multicast/enabled", "false")

while True:
    try:
        session = zenoh.open(conf)
        break
    except Exception as e:
        print("[sink] z_open falhou (%s); retry 2s" % e, flush=True)
        time.sleep(2)

sub = session.declare_subscriber(args.key, on_sample)
print("[sink] inscrito em %s via %s" % (args.key, args.router), flush=True)

out = None
if args.csv:
    new = not os.path.exists(args.csv)
    out = open(args.csv, "a", newline="")
    w = csv.writer(out)
    if new:
        w.writerow(["minuto_utc", "node_id", "msgs", "seq_min", "seq_max", "lacunas"])

try:
    while True:
        time.sleep(60 - time.time() % 60)
        with lock:
            snap, stats = stats, {}
        minute = time.strftime("%Y-%m-%dT%H:%M:00", time.gmtime(time.time() - 1))
        for nid in sorted(snap):
            n, lo, hi = snap[nid]
            gaps = (hi - lo + 1) - n
            print("[sink] %s node %d: %d msgs (seq %d..%d, lacunas %d)" % (minute, nid, n, lo, hi, gaps),
                  flush=True)
            if out:
                w.writerow([minute, nid, n, lo, hi, gaps])
        if out:
            out.flush()
except KeyboardInterrupt:
    pass
finally:
    sub.undeclare()
    session.close()
