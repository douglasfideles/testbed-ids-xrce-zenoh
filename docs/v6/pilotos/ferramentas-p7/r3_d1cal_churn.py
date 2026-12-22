#!/usr/bin/env python3
"""R3 (refação do P7): reconexões XRCE do D1-cal medidas NO PCAP do run4, só nas 42 janelas de DiscoveryFlood do
split train (janelas-calibracao.csv). Usa o churn_medir.py SEM MUDANÇA (subprocesso) com um labels.csv por pcap.
A janela medida é a do RÓTULO do run4 (labels-xrce-3d.csv, hora local BRT = UTC-3) que contém o t_ini_ms da janela do
D1-cal: 2 min, como nas fatias emuladas (a janela do D1-cal vem dos fluxos e pode ter duração 0). Janela que cruza a
troca de arquivo horário: os dois pcaps são concatenados num temporário. O atacante (.102) sai das médias por nó.
uso: r3_d1cal_churn.py <janelas-calibracao.csv> <churn_medir.py> <out.json> <labels-run4.csv> <dir_pcap> [...]"""
import sys, csv, struct, os, subprocess, json, re, datetime, statistics as st
cal, churn, out, labf = sys.argv[1:5]; dirs = sys.argv[5:]; ATK = "192.168.0.102"
wins = [(r["janela"], int(r["t_ini_ms"]) / 1000, int(r["t_fim_ms"]) / 1000) for r in csv.DictReader(open(cal))
        if r["cenario"] == "D1-v6" and r["protocolo"] == "xrce" and r["classe"] == "DiscoveryFlood" and r["split"] == "train"]
import calendar
def lt(x): return calendar.timegm(datetime.datetime.strptime(x.strip(), "%Y-%m-%dT%H:%M:%S").timetuple()) + 3 * 3600
labs = sorted({(lt(r["inicio"]), lt(r["fim"])) for r in csv.DictReader(open(labf)) if r["tipo"] == "discovery_flood"})
w2 = []
for n, a, b in wins:
    m = [l for l in labs if l[0] - 5 <= a <= l[1] + 5]
    assert len(m) == 1, (n, a, m)
    w2.append((n, float(m[0][0]), float(m[0][1])))
wins = w2
pcaps = {}
for d in dirs:
    for f in sorted(os.listdir(d)):
        if f.endswith(".pcap"): pcaps.setdefault(f, os.path.join(d, f))
def span(p):
    f = open(p, "rb"); gh = f.read(24); ns = struct.unpack("<I", gh[:4])[0] == 0xa1b23c4d; t0 = t1 = None
    while True:
        h = f.read(16)
        if len(h) < 16: break
        sec, frac, incl, _ = struct.unpack("<IIII", h); f.seek(incl, 1)
        t1 = sec + frac / (1e9 if ns else 1e6)
        if t0 is None: t0 = t1
    return t0, t1
u = lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
res = {}; spans = {}; prev = None
for name, p in sorted(pcaps.items()):
    t0, t1 = span(p); spans[name] = (t0, t1)
    mine = [w for w in wins if w[1] >= t0 and w[2] <= t1 and w[0] not in res]
    cross = [w for w in wins if w[1] < t0 < w[2]]
    if cross and prev:
        tmp = "/tmp/r3-merge.pcap"
        with open(tmp, "wb") as g:
            g.write(open(prev, "rb").read()); h = open(p, "rb"); h.seek(24); g.write(h.read())
        mine, pp, merged = cross, tmp, True
        todo = [(cross, tmp), ([w for w in wins if w[1] >= t0 and w[2] <= t1 and w[0] not in res], p)]
    else:
        todo = [(mine, p)]
    prev = p
    for mine, pp in todo:
      if not mine: continue
      lab = "/tmp/r3-" + name + ".csv"
      with open(lab, "w") as g:
          g.write("inicio,fim,tipo\n")
          for w in mine: g.write("%s,%s,discovery_flood\n" % (u(w[1]), u(w[2])))
      txt = subprocess.run([sys.executable, churn, pp, lab], capture_output=True, text=True).stdout
      blocks = re.split(r"\n(?=\S)", txt); k = 0
      for b in blocks:
          m = re.match(r"discovery_flood\s+([\d.]+) s\s+reconexões na janela = (\d+)", b)
          if not m: continue
          w = mine[k]; k += 1
          nodes = re.findall(r"^\s+(\S+)\s+reconexões=\s*(\d+)\s+pub=([\d.]+)/s.*?CREATE_CLIENT: (?:(\d+) séries, média ([\d.]+)|0)", b, re.M)
          res[w[0]] = {"pcap": name + ("+ant" if pp != p else ""), "dur_s": float(m.group(1)), "reconexoes": int(m.group(2)),
                       "por_no": {n: int(r) for n, r, _, _, _ in nodes if n != ATK}, "pub_s": [float(x[2]) for x in nodes if x[0] != ATK],
                       "cc_media": [float(x[4]) for x in nodes if x[4] and x[0] != ATK]}
      os.remove(lab)
falt = [w[0] for w in wins if w[0] not in res]
v = [r["reconexoes"] for r in res.values()]
summ = {"janelas_cal": len(wins), "medidas": len(res), "faltam": falt,
        "reconexoes_media": st.mean(v) if v else None, "mediana": st.median(v) if v else None,
        "desvio": st.pstdev(v) if v else None, "min": min(v) if v else None, "max": max(v) if v else None,
        "nos_por_janela": sorted({len(r["por_no"]) for r in res.values()}),
        "pub_s_media": st.mean([x for r in res.values() for x in r["pub_s"]]) if v else None,
        "cc_media": st.mean([x for r in res.values() for x in r["cc_media"]]) if v else None}
json.dump({"resumo": summ, "janelas": res, "pcaps": spans}, open(out, "w"), indent=1)
print(json.dumps(summ, indent=1))
print("valores:", sorted(v))
