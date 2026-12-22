#!/usr/bin/env python3
"""Reescala o tempo de uma rodada ACELERADA do D2 para o tempo VIRTUAL.

    t_virtual = T0v + (t_real - T0r) * k

Aplica a mesma transformação ao pcap (timestamp de cada pacote) e aos rótulos do
orquestrador (inicio/fim), para que o dataset acelerado tenha a mesma linha do tempo
de uma rodada em tempo real (e, com T0v = T0 do D1, a mesma linha do tempo do D1).

Os parâmetros vêm do YAML da campanha acelerada (gen_campaign_emu.sh com TIME_SCALE):
  time_scale, t0_real, tz_real_h, t0_virtual, tz_virtual_h
ou podem ser passados à mão (--k, --t0-real, --tz-real, --t0-virtual, --tz-virtual).

Uso:
  rescale_time.py --campaign camp.yaml --pcap-in x.pcap --pcap-out x.v.pcap \\
                  [--labels-in l.csv --labels-out l.v.csv]

Saída dos rótulos: ISO em segundos no fuso tz_virtual -> label_flows.py com
--label-tz-hours <tz_virtual>. Pcap: mesmo formato (µs ou ns) da entrada.
"""
import argparse, csv, datetime, struct, sys

def parse_dt(s, tz_h):
    s = s.strip().replace("T", " ")
    fmt = "%Y-%m-%d %H:%M:%S.%f" if "." in s else "%Y-%m-%d %H:%M:%S"
    tz = datetime.timezone(datetime.timedelta(hours=tz_h))
    return datetime.datetime.strptime(s, fmt).replace(tzinfo=tz).timestamp()

def fmt_dt(epoch, tz_h):
    tz = datetime.timezone(datetime.timedelta(hours=tz_h))
    return datetime.datetime.fromtimestamp(round(epoch), tz).strftime("%Y-%m-%dT%H:%M:%S")

ap = argparse.ArgumentParser()
ap.add_argument("--campaign")
ap.add_argument("--k", type=float)
ap.add_argument("--t0-real"); ap.add_argument("--tz-real", type=float)
ap.add_argument("--t0-virtual"); ap.add_argument("--tz-virtual", type=float)
ap.add_argument("--pcap-in"); ap.add_argument("--pcap-out")
ap.add_argument("--labels-in"); ap.add_argument("--labels-out")
ap.add_argument("--v-to", help="recorta: só pacotes com tempo virtual em [T0v, v_to) (fatias)")
a = ap.parse_args()

if a.campaign:
    import yaml
    c = yaml.safe_load(open(a.campaign))
    a.k = a.k or float(c["time_scale"])
    a.t0_real = a.t0_real or str(c["t0_real"])
    a.t0_virtual = a.t0_virtual or str(c["t0_virtual"])
    a.tz_real = a.tz_real if a.tz_real is not None else float(c.get("tz_real_h", 0))
    a.tz_virtual = a.tz_virtual if a.tz_virtual is not None else float(c.get("tz_virtual_h", -3))
    a.v_to = a.v_to or (str(c["v_to"]) if c.get("v_to") else None)
if not (a.k and a.t0_real and a.t0_virtual) or a.tz_real is None or a.tz_virtual is None:
    sys.exit("faltam parâmetros: --campaign ou --k/--t0-real/--tz-real/--t0-virtual/--tz-virtual")

K = a.k
T0R = parse_dt(a.t0_real, a.tz_real)
T0V = parse_dt(a.t0_virtual, a.tz_virtual)
virt = lambda t: T0V + (t - T0R) * K
VTO = parse_dt(a.v_to, a.tz_virtual) if a.v_to else None   # recorte da fatia
print("k=%g  T0 real=%s (UTC%+g)  ->  T0 virtual=%s (UTC%+g)"
      % (K, a.t0_real, a.tz_real, a.t0_virtual, a.tz_virtual), file=sys.stderr)

if a.pcap_in:
    MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
             b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
    fi = open(a.pcap_in, "rb", buffering=1 << 22)
    fo = open(a.pcap_out, "wb", buffering=1 << 22)
    gh = fi.read(24)
    if gh[:4] not in MAGIC:
        sys.exit("pcap não suportado (pcapng?): %s" % a.pcap_in)
    end, res = MAGIC[gh[:4]]
    hdr = struct.Struct(end + "IIII")
    fo.write(gh)
    n = 0; first = last = None
    while True:
        h = fi.read(16)
        if len(h) < 16:
            break
        sec, frac, incl, orig = hdr.unpack(h)
        t = virt(sec + frac / res)
        if VTO is not None and not (T0V <= t < VTO):   # fora da fatia: aquecimento/rabo
            fi.seek(incl, 1); continue
        s = int(t // 1); f = int(round((t - s) * res))
        if f >= res:
            s += 1; f -= int(res)
        fo.write(hdr.pack(s, f, incl, orig))
        fo.write(fi.read(incl))
        n += 1
        if first is None: first = t
        last = t
    fi.close(); fo.close()
    print("pcap: %d pacotes, virtual %s -> %s (%.2f h)"
          % (n, fmt_dt(first, a.tz_virtual), fmt_dt(last, a.tz_virtual), (last - first) / 3600),
          file=sys.stderr)

if a.labels_in:
    rows = list(csv.DictReader(open(a.labels_in)))
    with open(a.labels_out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys() if rows else [])
        w.writeheader()
        for r in rows:
            r["inicio"] = fmt_dt(virt(parse_dt(r["inicio"], a.tz_real)), a.tz_virtual)
            r["fim"] = fmt_dt(virt(parse_dt(r["fim"], a.tz_real)), a.tz_virtual)
            w.writerow(r)
    print("rótulos: %d janelas -> %s" % (len(rows), a.labels_out), file=sys.stderr)
