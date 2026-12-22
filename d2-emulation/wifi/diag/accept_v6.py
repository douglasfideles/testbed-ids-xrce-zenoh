#!/usr/bin/env python3
"""Critérios novos de aceite por fatia da v6 (PLANO-V6 3.3, nível fatia), chamado pelo accept_slice.sh.

  (a) congelamento: a sentinela (sentinel_stall.sh -> stall.jsonl) cobre a fatia ATÉ O FIM e não registrou
      evento >= 100 ms nem mais de 5 eventos >= 50 ms por hora dentro do intervalo da fatia. A sentinela
      grava um bloco só quando ele fecha: se o último bloco ainda não passou do t_end_real, espera
      (até STALL_WAIT_S; padrão = maior bloco visto + 30 s). Se a cauda continuar descoberta, REGISTRA
      (cauda_descoberta_s e "avisos" no JSON) sem reprovar: decisão B10 item 17 do PREREG (11/12). A cobertura
      mínima (STALL_MIN_COBERTURA) continua critério. STALL_CAUDA_REPROVA=1 volta ao comportamento antigo;
  (b) silêncio: silence2.py no pcap da fatia com silêncio >= 200 ms fora de ataque <= 2/h e volta
      conjunta <= 50 % dos silêncios. Como no plano, a volta conjunta vale com qualquer n
      (SIL_VOLTA_MIN_N padrão 0); exigir um n mínimo é afrouxamento e depende do PREREG;
  (c) wmediumd: WMD_NL_RCVBUF pedido = o do cenário, buffer efetivo = 2x (o kernel dobra o pedido;
      se net.core.rmem_max for menor, corta em silêncio) e 0 descarte no netlink nas janelas de Fuzzing.

Só stdlib. Intervalo da fatia = [t0_real, t_end_real] da campanha (UTC). Cada critério só é avaliado
se o argumento correspondente vier. Imprime 'OK <resumo>' ou 'FALHA <motivos> | <resumo>' e grava
<rundir>/ACCEPT-v6.json. Sai 0 (OK) ou 1 (FALHA).

uso: accept_v6.py --rundir R --proto xrce|zenoh [--stall-log X [--require-stall]]
                  [--rcvbuf 262144 --wmd-log Y] [--silence-json Z]
"""
import argparse
import bisect
import csv
import datetime as dt
import json
import os
import re
import sys
import time

E = os.environ.get
STALL_MAX_GE100 = int(E("STALL_MAX_GE100", "0"))
STALL_BLOCK_S = float(E("STALL_BLOCK_S", "60"))       # o mesmo padrão do sentinel_stall.sh
STALL_WAIT_S = E("STALL_WAIT_S")                       # vazio = maior bloco visto no arquivo + 30 s
STALL_MAX_GE50_H = float(E("STALL_MAX_GE50_H", "5"))
STALL_MIN_COB = float(E("STALL_MIN_COBERTURA", "0.9"))
STALL_CAUDA_REPROVA = E("STALL_CAUDA_REPROVA", "0") == "1"   # B10 item 17: padrão = só registrar
SIL_MAX_H = float(E("SIL_MAX_H", "2"))
SIL_VOLTA_MAX = float(E("SIL_VOLTA_MAX", "0.5"))
SIL_VOLTA_MIN_N = int(E("SIL_VOLTA_MIN_N", "0"))   # 0 = o plano (3.3 b) sem mínimo
WMD_SAMPLE_S = float(E("WMD_SAMPLE_S", "10"))

ap = argparse.ArgumentParser()
ap.add_argument("--rundir", required=True)
ap.add_argument("--proto", required=True)
ap.add_argument("--stall-log")
ap.add_argument("--require-stall", action="store_true")
ap.add_argument("--rcvbuf", type=int)
ap.add_argument("--wmd-log")
ap.add_argument("--silence-json")
a = ap.parse_args()
R, P = a.rundir, a.proto
bad, res = [], {}
avisos = []


def utc(s):
    return dt.datetime.strptime(s.strip().strip("'\"").replace("T", " "), "%Y-%m-%d %H:%M:%S") \
        .replace(tzinfo=dt.timezone.utc).timestamp()


camp = os.path.join(R, "capture", "%s.campaign.yaml" % P)
kv = {}
try:
    for ln in open(camp, encoding="utf-8"):
        m = re.match(r"^(t0_real|t_end_real|tz_real_h):\s*(.+?)\s*$", ln)
        if m:
            kv[m.group(1)] = m.group(2)
    A, B = utc(kv["t0_real"]), utc(kv["t_end_real"])
    if float(kv.get("tz_real_h", "0") or 0) != 0:
        raise ValueError("tz_real_h != 0")
except Exception as e:  # sem intervalo não dá para avaliar nada
    print("FALHA v6-sem-intervalo(%s) | campanha=%s" % (e, camp))
    sys.exit(1)
horas = max((B - A) / 3600.0, 1e-9)
res["intervalo_utc"] = [kv["t0_real"].strip("'\""), kv["t_end_real"].strip("'\"")]
st = {}
try:
    st = json.load(open(os.path.join(R, "state.json")))
except Exception:
    pass
NS, WPID = st.get("netns"), st.get("wmediumd_pid")

# ---------------- (a) sentinela de congelamento ----------------
if a.stall_log:
    def blocos():
        out = []
        try:
            for ln in open(a.stall_log, encoding="utf-8"):
                try:
                    r = json.loads(ln)
                except ValueError:
                    continue
                if "t0" in r and "t1" in r:
                    out.append(r)
        except OSError:
            pass
        return out

    # espera o bloco que contém o t_end_real fechar (a sentinela só grava o bloco no fim dele)
    blk = blocos(); t_esp = time.time(); esperou = 0.0
    vivo = os.path.isfile(a.stall_log) or os.path.isfile(a.stall_log + ".lock")
    while vivo:
        if blk and max(r["t1"] for r in blk) >= B:
            break
        lim = float(STALL_WAIT_S) if STALL_WAIT_S else \
            (max([r["t1"] - r["t0"] for r in blk] or [STALL_BLOCK_S]) + 30)
        esperou = time.time() - t_esp
        if esperou >= lim:
            break
        time.sleep(min(5.0, max(0.5, lim - esperou)))
        blk = blocos()
    esperou = round(time.time() - t_esp, 1)
    if not blk and not os.path.isfile(a.stall_log):
        if a.require_stall:
            bad.append("sentinela-ausente")
        res["stall"] = None
    else:
        cob = 0.0; ev = []; nblk = 0; mx = 0.0
        t1max = max([r["t1"] for r in blk] or [0.0])
        for r in blk:
            o = min(r["t1"], B) - max(r["t0"], A)
            if o <= 0:
                continue
            nblk += 1; cob += o
            for t, ms in r.get("ev", []):
                if A <= t <= B:
                    ev.append(ms); mx = max(mx, ms)
        cobf = min(1.0, cob / (B - A))   # blocos de uma sentinela não se sobrepõem (flock); o min só protege
        g100 = sum(1 for x in ev if x >= 100); g50h = sum(1 for x in ev if x >= 50) / horas
        cauda = round(B - t1max, 1) if t1max < B else 0.0   # s do fim da fatia sem bloco fechado
        res["stall"] = dict(blocos=nblk, cobertura=round(cobf, 3), ge100=g100, ge50_por_h=round(g50h, 2),
                            max_ev_ms=round(mx, 1), cauda_descoberta_s=cauda, espera_s=esperou)
        if cauda > 0:
            (bad if STALL_CAUDA_REPROVA else avisos).append("sentinela-cauda-descoberta=%.0fs" % cauda)
        if cobf < STALL_MIN_COB:
            bad.append("sentinela-cobertura=%.2f" % cobf)
        if g100 > STALL_MAX_GE100:
            bad.append("congelamento-ge100=%d(max=%.0fms)" % (g100, mx))
        if g50h > STALL_MAX_GE50_H:
            bad.append("congelamento-ge50=%.1f/h" % g50h)

# ---------------- (c) wmediumd: buffer netlink e descartes no Fuzzing ----------------
if a.rcvbuf:
    amostras = []
    if a.wmd_log and os.path.isfile(a.wmd_log):
        for ln in open(a.wmd_log, encoding="utf-8", errors="replace"):
            f = ln.split()
            if len(f) < 4 or f[0] != "T" or f[2] != NS:
                continue
            t = float(f[1])
            if not (A - 120 <= t <= B + 120):
                continue
            kvs = dict(x.split("=", 1) for x in f[3:] if "=" in x)
            if WPID and kvs.get("pid") not in (None, str(WPID)):
                continue
            amostras.append((t, kvs))
    amostras.sort(key=lambda x: x[0])
    if amostras and not WPID:
        # sem state.json: fica com o wmediumd (pid) que mais aparece dentro da fatia; o contador de
        # descartes é por socket, então misturar processos daria diferenças sem sentido
        conta = {}
        for t, k in amostras:
            if A <= t <= B:
                conta[k.get("pid")] = conta.get(k.get("pid"), 0) + 1
        if conta:
            pid_m = max(conta, key=conta.get)
            amostras = [(t, k) for t, k in amostras if k.get("pid") == pid_m]
    if not amostras:
        bad.append("rcvbuf-sem-amostra(ns=%s)" % NS)
        res["wmediumd"] = None
    else:
        ped = sorted({k.get("pedido", "?") for _, k in amostras})
        rbs = sorted({k.get("rb", "?") for _, k in amostras})
        exe = sorted({k.get("exe", "?") for _, k in amostras})
        dv = [(t, int(k["d"])) for t, k in amostras if k.get("d", "?").isdigit()]
        if ped != [str(a.rcvbuf)]:
            bad.append("rcvbuf-pedido=%s" % ",".join(ped))
        if rbs != [str(2 * a.rcvbuf)]:
            bad.append("rcvbuf-efetivo=%s(esperado %d; ver net.core.rmem_max)" % (",".join(rbs), 2 * a.rcvbuf))
        # janelas de Fuzzing (rótulos crus, relógio da VM = UTC)
        fz = []
        try:
            for r in csv.DictReader(open(os.path.join(R, "labels", "labels-%s-emu.csv" % P), encoding="utf-8")):
                if r.get("rotulo", "").endswith("Fuzzing"):
                    fz.append((utc(r["inicio"]), utc(r["fim"])))
        except OSError:
            pass
        ts = [t for t, _ in dv]
        desc_fz = 0; sem_antes = 0; sem_depois = 0
        for ini, fim in fz:
            if not dv:
                break
            i = bisect.bisect_right(ts, ini) - 1        # última amostra <= início da janela
            j = bisect.bisect_left(ts, fim + WMD_SAMPLE_S)  # primeira amostra >= fim + 1 período
            if i < 0:
                # nenhuma amostra antes da janela: o contador é por socket e nasce em 0 com o wmediumd
                # (amostras filtradas por pid), então a base conservadora é 0 (pode contar a mais, nunca a menos)
                d0 = 0; sem_antes += 1
            else:
                d0 = dv[i][1]
            if j < len(dv):
                d1 = dv[j][1]
            elif ts[-1] >= fim:
                d1 = dv[-1][1]                          # wmediumd fechou logo depois da janela: última amostra
            else:
                sem_depois += 1; continue               # janela não observada até o fim
            desc_fz += max(0, d1 - d0)
        desc_tot = (dv[-1][1] - dv[0][1]) if dv else None
        res["wmediumd"] = dict(amostras=len(amostras), pedido=ped, rb=rbs, exe=exe, janelas_fuzzing=len(fz),
                               descartes_fuzzing=desc_fz, descartes_fatia=desc_tot,
                               fuzzing_sem_amostra_antes=sem_antes, fuzzing_sem_amostra_depois=sem_depois)
        if not dv:
            bad.append("netlink-sem-contador")
        elif sem_depois:
            bad.append("netlink-fuzzing-sem-amostra-depois=%d" % sem_depois)
        elif desc_fz > 0:
            bad.append("netlink-descartes-fuzzing=%d" % desc_fz)

# ---------------- (b) silêncio no pcap da fatia ----------------
if a.silence_json is not None:
    try:
        S = json.loads(open(a.silence_json, encoding="utf-8").read().strip().splitlines()[-1])
        sa = S["sem_ataque"]
        n = int(sa.get("n") or 0); ph = float(sa.get("por_hora") or 0); vc = sa.get("volta_conj")
        res["silencio"] = dict(horas=S.get("horas"), horas_sem_ataque=S.get("horas_sem_ataque"), n=n,
                               por_hora=ph, volta_conj=vc, com_ataque=S.get("com_ataque"))
        if ph > SIL_MAX_H:
            bad.append("silencio=%.1f/h" % ph)
        if vc is not None and n >= SIL_VOLTA_MIN_N and float(vc) > SIL_VOLTA_MAX:
            bad.append("volta-conjunta=%.2f(n=%d)" % (float(vc), n))
    except Exception as e:
        bad.append("silencio-sem-resultado")
        res["silencio"] = dict(erro=str(e))

res["criterios"] = dict(STALL_MAX_GE100=STALL_MAX_GE100, STALL_WAIT_S=STALL_WAIT_S or "bloco+30", STALL_MAX_GE50_H=STALL_MAX_GE50_H,
                        STALL_MIN_COBERTURA=STALL_MIN_COB, STALL_CAUDA_REPROVA=STALL_CAUDA_REPROVA, SIL_MAX_H=SIL_MAX_H, SIL_VOLTA_MAX=SIL_VOLTA_MAX,
                        SIL_VOLTA_MIN_N=SIL_VOLTA_MIN_N, rcvbuf=a.rcvbuf)
res["motivos"] = bad
res["avisos"] = avisos
res["ok"] = not bad
with open(os.path.join(R, "ACCEPT-v6.json"), "w", encoding="utf-8") as f:
    json.dump(res, f, ensure_ascii=False, indent=1)
resumo = []
if res.get("stall"):
    resumo.append("stall=cob%.2f/ge100:%d/ge50:%.1fh" % (res["stall"]["cobertura"], res["stall"]["ge100"],
                                                         res["stall"]["ge50_por_h"]))
if res.get("silencio") and "n" in res["silencio"]:
    resumo.append("sil=%s/h(n=%d,volta=%s)" % (res["silencio"]["por_hora"], res["silencio"]["n"],
                                               res["silencio"]["volta_conj"]))
if res.get("wmediumd"):
    w = res["wmediumd"]
    resumo.append("wmd=rb%s/dfz%s" % (",".join(w["rb"]), w["descartes_fuzzing"]))
print(("OK " if not bad else "FALHA %s | " % " ".join(bad)) + " ".join(resumo))
sys.exit(0 if not bad else 1)
