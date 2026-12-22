#!/usr/bin/env python3
"""Métricas D1 (físico) × D2 (emulado) por dataset, em blocos (pouca RAM)."""
import json, sys
from collections import Counter, defaultdict
import pandas as pd

ROOT = "/mnt/d/PROJETOS/react/Git/testbed-ids-xrce-zenoh"
SETS = {
    "D1-xrce":  (f"{ROOT}/d1-physical/final/xrce/dataset-xrce.csv",   "192.168.0", ["103", "109", "105"]),
    "D1-zenoh": (f"{ROOT}/d1-physical/final/zenoh/dataset-zenoh.csv", "192.168.0", ["107", "108", "109"]),
    "D2-xrce":  (f"{ROOT}/d2-emulation/data/dataset-xrce-emu.csv",    "10.0.0",    ["103", "106", "105"]),
    "D2-zenoh": (f"{ROOT}/d2-emulation/data/dataset-zenoh-emu.csv",   "10.0.1",    ["107", "108", "109"]),
}
COLS = ["src_ip", "dst_ip", "src_port", "dst_port", "protocol",
        "bidirectional_first_seen_ms", "bidirectional_last_seen_ms",
        "bidirectional_duration_ms", "bidirectional_packets", "bidirectional_bytes",
        "application_name", "Attack_Type"]

def run(name, path, ipb, nodes):
    broker, atk = f"{ipb}.101", f"{ipb}.102"
    node_ips = {f"{ipb}.{n}" for n in nodes}
    cls = defaultdict(lambda: Counter())          # classe -> flows/pkts/bytes/dur
    ben_kind = defaultdict(Counter)               # nó-broker / infra -> flows/pkts
    ben_svc = Counter()                           # (proto,porta,app) -> flows (infra)
    node_pkts = Counter()                         # nó -> pacotes nó<->broker
    recon_proto = Counter(); scan_ports = set(); scan_dsts = Counter()
    tmin, tmax = None, None
    for ch in pd.read_csv(path, usecols=COLS, chunksize=1_000_000, low_memory=False):
        tmin = min(tmin or 1e18, ch.bidirectional_first_seen_ms.min())
        tmax = max(tmax or 0, ch.bidirectional_last_seen_ms.max())
        g = ch.groupby("Attack_Type").agg(f=("protocol", "size"), p=("bidirectional_packets", "sum"),
                                          b=("bidirectional_bytes", "sum"), d=("bidirectional_duration_ms", "sum"))
        for a, r in g.iterrows():
            for k in "fpbd":
                cls[a][k] += int(r[k])
        ben = ch[ch.Attack_Type == "Benign"]
        nb = (ben.src_ip.isin(node_ips) & (ben.dst_ip == broker)) | (ben.dst_ip.isin(node_ips) & (ben.src_ip == broker))
        for kind, sub in (("no-broker", ben[nb]), ("outros", ben[~nb])):
            ben_kind[kind]["f"] += len(sub); ben_kind[kind]["p"] += int(sub.bidirectional_packets.sum())
        o = ben[~nb]
        for (pr, dp, app), n in o.groupby(["protocol", "dst_port", "application_name"], dropna=False).size().items():
            ben_svc[f"proto={pr} dport={dp} app={app}"] += int(n)
        s = ben[nb]
        for ip, n in s.assign(node=s.src_ip.where(s.src_ip != broker, s.dst_ip)).groupby("node").bidirectional_packets.sum().items():
            node_pkts[ip] += int(n)
        rc = ch[ch.Attack_Type == "Recon"]
        recon_proto.update(rc.protocol.astype(str).tolist())
        sc = ch[ch.Attack_Type == "Scan"]
        scan_ports.update(sc.dst_port.unique().tolist())
        scan_dsts.update(sc.dst_ip.tolist())
        print(name, "chunk ok", file=sys.stderr, flush=True)
    hours = (tmax - tmin) / 3.6e6
    return {
        "span_h": round(hours, 2),
        "classes": {a: dict(c) for a, c in cls.items()},
        "benign_kind": {k: dict(v) for k, v in ben_kind.items()},
        "benign_infra_top": ben_svc.most_common(15),
        "node_pkts_per_h": {ip: round(n / hours) for ip, n in sorted(node_pkts.items())},
        "recon_proto": dict(recon_proto),
        "scan_unique_dports": len(scan_ports),
        "scan_dsts": dict(scan_dsts.most_common(5)),
    }

out = {n: run(n, *v) for n, v in SETS.items()}
json.dump(out, open(sys.argv[1], "w"), indent=1, default=str)
print("FIM")
