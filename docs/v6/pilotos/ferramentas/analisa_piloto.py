#!/usr/bin/env python3
"""Métricas por janela de um piloto da v6 contra as JANELAS DE CALIBRAÇÃO do D1 (nunca o D1-r2).

Mesmas definições do processing/verify_v6.py (melhor limiar único, SYN->RST = src2dst_min_piat_ms, SYN-ACK
retransmitido = dst2src_packets > 1, anúncios de vida curta = Benign -> 7400 com src2dst_min_ps < 200, padding =
menor pacote de ida < 60 B nos fluxos para o broker), mas POR JANELA: no piloto as janelas vêm dos rótulos do
orquestrador (UTC); na referência, das janelas de calibração (docs/v6/janelas-calibracao.csv, split=train).

uso: analisa_piloto.py --piloto <csv de fluxos rotulados> --rotulos <labels-<p>-emu.csv> --proto <xrce|zenoh>
        --ref <datasets-sem-ruido/D1-v6/dataset-<p>.csv> --cal <janelas-calibracao.csv> [--cal-cenario D1-v6]
        [--cache <ref.pkl>] [--nos-piloto 3] [--nos-ref 3] --out <saida.json>
"""
import argparse, datetime, json, os, pickle, sys
import numpy as np, pandas as pd

ap = argparse.ArgumentParser()
for k in ("--piloto", "--rotulos", "--proto", "--ref", "--cal", "--out"): ap.add_argument(k, required=True)
ap.add_argument("--cal-cenario", default="D1-v6"); ap.add_argument("--cache", default="")
ap.add_argument("--nos-piloto", type=int, default=3); ap.add_argument("--nos-ref", type=int, default=3)
ap.add_argument("--margem-ms", type=int, default=5000); ap.add_argument("--ref-inteira-dos", action="store_true")
a = ap.parse_args()
COLS = ["Attack_Type", "protocol", "src_ip", "dst_ip", "src_port", "dst_port", "bidirectional_first_seen_ms",
        "bidirectional_duration_ms", "bidirectional_packets", "src2dst_packets", "dst2src_packets", "src2dst_min_ps",
        "src2dst_max_ps", "bidirectional_max_ps", "src2dst_min_piat_ms", "dst2src_max_piat_ms", "bidirectional_max_piat_ms"]
TS = "bidirectional_first_seen_ms"
CAUDA_S = 60_000   # reconexões: anúncios curtos de [início da janela de DF, fim + 60 s]

def bal(a_, b_):
    if len(a_) == 0 or len(b_) == 0: return float("nan")
    v = np.concatenate([a_, b_]).astype(float); y = np.concatenate([np.ones(len(a_)), np.zeros(len(b_))])
    o = np.argsort(v, kind="mergesort"); v, y = v[o], y[o]
    tpr = np.cumsum(y) / y.sum(); fpr = np.cumsum(1 - y) / (1 - y).sum()
    last = np.r_[v[1:] != v[:-1], True]
    return float((0.5 * np.abs(tpr - fpr) + 0.5)[last].max())

def load(p, keep=None):
    hdr = pd.read_csv(p, nrows=0).columns; use = [c for c in COLS if c in hdr]
    out = []
    for ch in pd.read_csv(p, usecols=use, chunksize=500_000, low_memory=False):
        ch["Attack_Type"] = ch["Attack_Type"].astype(str)
        out.append(ch if keep is None else ch[keep(ch)])
    return pd.concat(out, ignore_index=True)

def windows_from_labels(p):
    L = pd.read_csv(p)
    f = lambda s: datetime.datetime.fromisoformat(str(s)).replace(tzinfo=datetime.timezone.utc).timestamp() * 1000
    return [(f(r.inicio), f(r.fim), str(r.rotulo).replace("ATTACK-", "").replace("BENIGN", "Benign"), i) for i, r in enumerate(L.itertuples())]

def windows_from_cal(p, proto, cen):
    w = pd.read_csv(p); w = w[(w.cenario == cen) & (w.protocolo == proto) & (w.split == "train")]
    return [(float(r.t_ini_ms), float(r.t_fim_ms), r.classe, r.janela) for r in w.itertuples()]

def metricas(df, wins, broker, atk, nos, rotulo_df=True):
    """Uma linha por janela. df = fluxos rotulados; wins = (t_ini, t_fim, classe, id)."""
    ts = df[TS].to_numpy(np.int64); rows = []; pooled = {}
    for t0, t1, c, wid in wins:
        if c == "Benign": continue
        m = (ts >= t0 - a.margem_ms) & (ts <= t1 + a.margem_ms)
        d = df[m & (df.Attack_Type == c).to_numpy()]
        dur = max((t1 - t0) / 1000.0, 1.0)
        r = dict(classe=c, janela=str(wid), t_ini_ms=int(t0), dur_s=round(dur, 1), fluxos=len(d),
                 pacotes=int(d.bidirectional_packets.sum()), fluxos_s=round(len(d) / dur, 2),
                 pacotes_ida=int(d.src2dst_packets.sum()), pacotes_volta=int(d.dst2src_packets.sum()),
                 ida_por_fluxo=round(float(d.src2dst_packets.mean()), 3) if len(d) else None)
        if c.startswith("DoS") or c.endswith("UdpDos"):
            r["synack_retx"] = round(float((d.dst2src_packets > 1).mean()), 5) if len(d) else None
            mx = 3 if a.proto == "zenoh" else 1
            r["fundidos"] = round(float((d.bidirectional_packets > mx).mean()), 5) if len(d) else None
            pooled.setdefault(c, []).append(d.src2dst_min_piat_ms.to_numpy(float))
            if len(d):
                q = np.percentile(d.src2dst_min_piat_ms, [10, 50, 90]); r.update(p10=q[0], p50=q[1], p90=q[2])
                # taxa pelos próprios fluxos (como o verify: n / (último - primeiro))
                r["fluxos_s_verify"] = round(len(d) / max((d[TS].max() - d[TS].min()) / 1000.0, 1.0), 2)
        if c == "Scan":
            u = d[d.protocol == 17]
            r["udp7447"] = int((u.dst_port == 7447).sum()); r["udp7446"] = int((u.dst_port == 7446).sum())
            r["tcp"] = int((d.protocol == 6).sum())
        if c == "Fuzzing":
            r["frac_ge50"] = round(float((d.src2dst_packets >= 50).mean()), 4) if len(d) else None
            r["dur_mediana_ms"] = float(d.bidirectional_duration_ms.median()) if len(d) else None
        if c == "DiscoveryFlood":
            mc = "239.255.0.1" if a.proto == "xrce" else "224.0.0.224"
            u = d[(d.protocol == 17) & (d.dst_ip.astype(str) == mc)]
            big = u[u.src2dst_packets > 1000]
            tail = u[(u.src2dst_packets <= 1000) & u.src_port.isin(set(big.src_port))]
            r["df_longos"] = len(big); r["df_caudas"] = len(tail)
            r["df_pk_cauda_mediana"] = float(tail.src2dst_packets.median()) if len(tail) else None
            if a.proto == "xrce":
                mb = (ts >= t0) & (ts <= t1 + CAUDA_S)
                b = df[mb & (df.Attack_Type == "Benign").to_numpy() & (df.dst_port == 7400).to_numpy()]
                r["anuncios"] = len(b); r["anuncios_curtos"] = int((b.src2dst_min_ps < 200).sum())
                r["anuncios_curtos_por_no"] = round(r["anuncios_curtos"] / nos, 3)
        if "DiscoveryPoison" in c:
            r["dp_max_ps_moda"] = int(d.src2dst_max_ps.mode().iloc[0]) if len(d) else None
            r["dp_sem_resposta"] = round(float((d.dst2src_packets == 0).mean()), 4) if len(d) else None
        rows.append(r)
    pad = df[(df.dst_ip.astype(str) == broker) & (df.src2dst_packets > 0)]
    padding = round(float((pad.src2dst_min_ps < 60).mean()), 5) if len(pad) else None
    return rows, {k: np.concatenate(v) if v else np.zeros(0) for k, v in pooled.items()}, padding

# ---------------- referência (com cache)
ipb_ref = "192.168.0"
if a.cache and os.path.exists(a.cache):
    REF = pickle.load(open(a.cache, "rb"))
else:
    wr = windows_from_cal(a.cal, a.proto, a.cal_cenario)
    iv = np.array([(w[0] - a.margem_ms, w[1] + a.margem_ms + CAUDA_S) for w in wr], dtype=np.int64)
    iv = iv[np.argsort(iv[:, 0])]
    def keep(ch):
        t = ch[TS].to_numpy(np.int64); k = np.searchsorted(iv[:, 0], t, side="right") - 1
        ok = k >= 0; ok[ok] = t[ok] <= iv[k[ok], 1]
        return ok | ch.Attack_Type.isin(["DoS-Heavy", "DoS-Light"]).to_numpy()
    dref = load(a.ref, keep)
    rows_r, pooled_r, pad_r = metricas(dref, wr, ipb_ref + ".101", ipb_ref + ".102", a.nos_ref)
    full_dos = {c: dref[dref.Attack_Type == c].src2dst_min_piat_ms.to_numpy(float) for c in ("DoS-Heavy", "DoS-Light")}
    REF = dict(rows=rows_r, pooled=pooled_r, padding=pad_r, full_dos=full_dos)
    if a.cache: pickle.dump(REF, open(a.cache, "wb"))

# ---------------- piloto
dp = load(a.piloto)
ipb = "10.0.0" if a.proto == "xrce" else "10.0.1"
wp = windows_from_labels(a.rotulos)
rows_p, pooled_p, pad_p = metricas(dp, wp, ipb + ".101", ipb + ".102", a.nos_piloto)

R = pd.DataFrame(REF["rows"]); P = pd.DataFrame(rows_p)
res = dict(proto=a.proto, piloto=a.piloto, padding_piloto=pad_p, padding_ref=REF["padding"], classes={})
for c in sorted(set(P.classe) if len(P) else []):
    p, r = P[P.classe == c], R[R.classe == c] if len(R) else pd.DataFrame()
    e = dict(janelas_piloto=len(p), janelas_ref_cal=len(r))
    for col in ("fluxos", "pacotes", "pacotes_ida", "pacotes_volta", "ida_por_fluxo", "fluxos_s", "fluxos_s_verify", "udp7447", "udp7446", "tcp", "frac_ge50", "dur_mediana_ms",
                "synack_retx", "fundidos", "df_longos", "df_caudas", "df_pk_cauda_mediana", "anuncios", "anuncios_curtos",
                "anuncios_curtos_por_no", "dp_max_ps_moda", "dp_sem_resposta"):
        if col in p.columns and p[col].notna().any():
            vp = float(p[col].mean()); vr = float(r[col].mean()) if col in r.columns and r[col].notna().any() else float("nan")
            e[col] = dict(piloto=round(vp, 4), ref_cal=round(vr, 4), razao=round(vp / vr, 4) if vr else None,
                          piloto_por_janela=[None if pd.isna(x) else round(float(x), 4) for x in p[col]])
    if c in pooled_p:
        qp = np.percentile(pooled_p[c], [10, 50, 90]).tolist() if len(pooled_p[c]) else None
        qr = np.percentile(REF["pooled"].get(c, np.zeros(1)), [10, 50, 90]).tolist() if len(REF["pooled"].get(c, [])) else None
        qf = np.percentile(REF["full_dos"].get(c, np.zeros(1)), [10, 50, 90]).tolist() if len(REF["full_dos"].get(c, [])) else None
        faixa = [[min(qf[i], qr[i]) - 0.5, max(qf[i], qr[i]) + 0.5] for i in range(3)] if qf and qr else None
        e["synrst_q"] = dict(piloto=qp, ref_cal=qr, ref_inteira=qf, faixa=faixa,
                             dentro=[faixa[i][0] <= qp[i] <= faixa[i][1] for i in range(3)] if faixa and qp else None)
    res["classes"][c] = e
if "DoS-Heavy" in pooled_p and "DoS-Light" in pooled_p:
    res["separabilidade"] = dict(piloto=bal(pooled_p["DoS-Heavy"], pooled_p["DoS-Light"]),
                                 ref_cal=bal(REF["pooled"].get("DoS-Heavy", []), REF["pooled"].get("DoS-Light", [])),
                                 ref_inteira=bal(REF["full_dos"]["DoS-Heavy"], REF["full_dos"]["DoS-Light"]))
json.dump(res, open(a.out, "w"), indent=1, default=float)
P.to_csv(a.out.replace(".json", "-janelas.csv"), index=False)
R.to_csv(a.out.replace(".json", "-ref-janelas.csv"), index=False)
for c, e in res["classes"].items():
    print(c, {k: (v["piloto"], v["ref_cal"], v["razao"]) if isinstance(v, dict) and "razao" in v else v for k, v in e.items()})
print("padding piloto/ref:", pad_p, REF["padding"]); print("separabilidade:", res.get("separabilidade"))
