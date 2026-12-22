#!/usr/bin/env python3
"""c5_nlbuf.py <dir_do_passo> [limite_por_hora=10000] [ref_E10_mediana_pps]
C1, C2 e C5 do AJUSTE-NLBUF.md (fixados antes). Lê stall.wmd.log do passo, os rótulos e ACCEPT/taxa.json de cada fatia.
Última linha: "C5 PASSA" ou "C5 REPROVA". Também serve ao vigia (descartes por hora de uma rodada: --rodada <base> <proto>)."""
import bisect, csv, datetime as dt, glob, json, os, sys


def amostras(f):
    S = {}
    for line in open(f):
        p = line.split()
        if p and p[0] == "T":
            try:
                S.setdefault((p[2], p[3]), []).append((int(p[1]), int(p[-1].split("=")[1])))  # (netns, pid=): contador nasce em 0 por wmediumd
            except (ValueError, IndexError):
                pass
    return S


def janelas(lab, rot=None):
    out = []
    for r in csv.DictReader(open(lab)):
        if rot is None or rot in r["rotulo"]:
            out.append(tuple(dt.datetime.fromisoformat(r[k]).replace(tzinfo=dt.timezone.utc).timestamp()
                             for k in ("inicio", "fim")))
    return out


def desc(v, wins):
    ts = [t for t, _ in v]; tot = 0
    for a, b in wins:
        i = max(bisect.bisect_right(ts, a) - 1, 0); j = min(bisect.bisect_left(ts, b + 15), len(ts) - 1)
        tot += max(0, v[j][1] - v[i][1])
    return tot


def por_hora(v):
    h = (v[-1][0] - v[0][0]) / 3600
    return (v[-1][1] - v[0][1]), h, ((v[-1][1] - v[0][1]) / h if h > 0 else 0.0)


if len(sys.argv) > 1 and sys.argv[1] == "--rodada":
    # --rodada <base_run> <proto>: uma linha por wmediumd (fatia) com descartes/h e no Fuzzing (para o vigia)
    base, pr = sys.argv[2], sys.argv[3]
    S = amostras(os.path.join(base, "stall.wmd.log")) if os.path.exists(os.path.join(base, "stall.wmd.log")) else {}
    for lab in sorted(glob.glob(f"{base}/main/{pr}/slice*/labels/labels-{pr}-emu.csv")):
        sid = lab.split("/slice")[1].split("/")[0]
        if not sid.isdigit():  # 20/12: dirs rejeitados (slice5.rej-..., slice5.anterior) não são fatias
            continue
        sl = int(sid)
        ns = sorted((k for k in S if k[0] in ("d2s%d" % sl, "d2s1%02d" % sl)), key=lambda k: S[k][-1][0])
        for k in ns[-1:]:  # o wmediumd mais recente da fatia (tentativa atual)
            tot, h, ph = por_hora(S[k])
            ataques = janelas(lab, "ATTACK")
            fora = tot - desc(S[k], ataques)  # descartes fora das janelas de ataque (+15 s de cauda)
            print("slice%d %s %s descartes=%d horas=%.2f por_hora=%.0f fuzzing=%d fora_ataque=%d df=%d dosh=%d" % (
                sl, k[0], k[1], tot, h, ph, desc(S[k], janelas(lab, "Fuzz")), max(fora, 0),
                desc(S[k], janelas(lab, "DiscoveryFlood")), desc(S[k], janelas(lab, "DoS-Heavy"))))
    sys.exit(0)

D = sys.argv[1]; LIM = float(sys.argv[2]) if len(sys.argv) > 2 else 10000.0
ref = float(sys.argv[3]) if len(sys.argv) > 3 else None
S = amostras(os.path.join(D, "stall.wmd.log"))
fs = sorted(x for x in glob.glob(os.path.join(D, "f*")) if os.path.isdir(x))
ok = bool(fs) and bool(S)
fz = []
for f in fs:
    fz += [w for lab in glob.glob(os.path.join(f, "labels", "*-emu.csv")) for w in janelas(lab, "Fuzz")]
    t = {}
    try: t = json.load(open(os.path.join(f, "taxa.json")))
    except Exception: pass
    try: acc = open(os.path.join(f, "ACCEPT")).read().strip()
    except Exception: acc = "SEM ACCEPT"
    c1 = t.get("nos_com_pacote") == 100; c2 = acc.startswith("ACEITA")
    ok = ok and c1 and c2
    m = t.get("mediana_pps")
    print("%s C1=%s(%s/100) C2=%s mediana_pps=%s%s | %s" % (os.path.basename(f), c1, t.get("nos_com_pacote"), c2, m,
          (" (%.3fx E10)" % (m / ref)) if (m and ref) else "", acc[:200]))
for k, v in sorted(S.items()):
    tot, h, ph = por_hora(v); dfz = desc(v, fz)
    a = dfz == 0; b = ph <= LIM
    ok = ok and a and b
    print("%s %s descartes=%d horas=%.2f por_hora=%.0f fuzzing=%d C5a=%s C5b=%s(<=%.0f)" % (k[0], k[1], tot, h, ph, dfz, a, b, LIM))
print("C5 %s" % ("PASSA" if ok else "REPROVA"))
