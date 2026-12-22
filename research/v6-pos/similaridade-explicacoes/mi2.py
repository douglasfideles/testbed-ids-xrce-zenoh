# Pergunta 3: informação mútua como o artigo descreve (l. 605 de paper/artigo-completo.tex), posterior à abertura.
# Amostra: janelas de treino do split 20261210, até 150 fluxos por bloco de 3 h e classe, 5 sementes; MI feature x alvo
# um-contra-o-resto por classe (sklearn mutual_info_classif, k=3), média das 5 sementes; top-10 entre as features com MI>0;
# Jaccard com o físico de referência; linha de base aleatória pelo número de features com MI>0.
# Variantes: V0 = pos/mi.py (sem correção); V1 = correção de cabeçalho e piso de quadro mínimo nos tamanhos de pacote;
# V2 = V1 sem fluxos ICMP; V1u = V1 com DoS-Heavy e DoS-Light unidos (Zenoh).
import sys, json, numpy as np, pandas as pd
from sklearn.feature_selection import mutual_info_classif
sys.path.insert(0, "/root/testbed-d2wifi/processing"); import transfer_xai as T
OUT = "/root/analise/v6-abertura/pos/st2/similaridade-explicacoes"
SE = [20261123, 1, 2, 3, 4]; K = 10
rng = np.random.default_rng(11)
GRUPOS = {"classico": ("D1-v6", [("D1-v6", "D1-r2", "piso"), ("D1-v6", "D2-wifi-v6f", "D2"), ("D1-v6", "D3-wifi-v6f", "D3")]),
          "netsecbed": ("D1-proto", [("D1-proto", "NetSecBed-wifi-v6f", "emulado"), ("D1-proto-par", "D1-proto-impar", "piso_par_impar")])}
PS = ["min", "mean", "max"]
DIRS = ["src2dst", "dst2src"]
info = {}

def corrige(df, raw):
    """Tamanhos de pacote sem cabeçalho (42 UDP/ICMP, 54 TCP, 66 TCP com timestamp) e com piso comum (18 / 6 B)."""
    df = df.copy(); l4 = raw.protocol.to_numpy(); tcp = l4 == 6
    aprox = np.zeros(len(df), bool); n = {}
    for d in DIRS:
        npk = raw[f"{d}_packets"].to_numpy(); mn = raw[f"{d}_min_ps"].to_numpy(float); mx = raw[f"{d}_max_ps"].to_numpy(float)
        H = np.where(tcp, np.where(mn >= 66, 66, 54), 42).astype(float); F = np.where(tcp, 6, 18).astype(float)
        for s in PS:
            v = raw[f"{d}_{s}_ps"].to_numpy(float)
            df[f"{d}_{s}_ps"] = np.where(npk > 0, np.maximum(v - H, F), 0.0)
        aprox |= (npk > 0) & (mn - H < F) & (mx - H > F)          # média só aproximada: há pacotes dos dois lados do limiar
        n[d] = npk
    tot = n["src2dst"] + n["dst2src"]
    a, b = df["src2dst_min_ps"].where(n["src2dst"] > 0, np.inf), df["dst2src_min_ps"].where(n["dst2src"] > 0, np.inf)
    df["bidirectional_min_ps"] = np.minimum(a, b).where(tot > 0, 0.0)
    df["bidirectional_max_ps"] = np.maximum(df["src2dst_max_ps"], df["dst2src_max_ps"])
    df["bidirectional_mean_ps"] = ((n["src2dst"] * df["src2dst_mean_ps"] + n["dst2src"] * df["dst2src_mean_ps"]) / np.maximum(tot, 1)).where(tot > 0, 0.0)
    return df, float(aprox.mean())

def carrega(sc, proto):
    raw = pd.read_csv(f"/root/analise/datasets-limpos/{sc}/dataset-{proto}.csv",
                      usecols=["bidirectional_first_seen_ms", "protocol", "bidirectional_packets"] + [f"{d}_{s}_ps" for d in DIRS for s in PS] + [f"{d}_packets" for d in DIRS])
    df = T.load_prep(sc, proto); assert len(df) == len(raw)
    assert np.array_equal(df.bidirectional_packets.to_numpy(), raw.bidirectional_packets.to_numpy()), f"ordem difere {sc}"
    for d in DIRS:   # a ordem e os valores de tamanho batem com o preparo
        assert np.allclose(df[f"{d}_min_ps"].to_numpy(float), raw[f"{d}_min_ps"].to_numpy(float)), sc
    bl = ((raw.bidirectional_first_seen_ms - raw.bidirectional_first_seen_ms.min()) // 10_800_000).to_numpy()
    return df.assign(bl=bl, l4=raw.protocol.to_numpy()), raw

def mi_de(df, cols, classes):
    tr = df[df.split == "train"]; out = {c: [] for c in classes}
    for s in SE:
        sm = tr.sample(frac=1, random_state=s).groupby(["bl", "Attack_Type"]).head(150)
        X = sm[cols].to_numpy(np.float32)
        for c in classes:
            out[c].append(mutual_info_classif(X, (sm.Attack_Type == c).to_numpy(), random_state=s))
    return {c: np.array(v) for c, v in out.items()}       # (sementes, features)

def topk(v, cols):
    return [cols[i] for i in np.argsort(-v)[:K] if v[i] > 0]

def jac(a, b):
    a, b = set(a), set(b); return len(a & b) / max(1, len(a | b))

def base(va, vb, n=20000):
    ua, ub = np.flatnonzero(va > 0), np.flatnonzero(vb > 0); ka, kb = min(K, len(ua)), min(K, len(ub))
    if not ka or not kb:
        return np.nan, len(ua), len(ub)
    return float(np.mean([jac(rng.choice(ua, ka, replace=False), rng.choice(ub, kb, replace=False)) for _ in range(n)])), len(ua), len(ub)

rows, tops = [], {}
for grupo, (ref, pares) in GRUPOS.items():
    for proto in ["xrce", "zenoh"]:
        cols = T.feature_sets(proto)["A"]
        scs = sorted({x for a, b, _ in pares for x in (a, b)})
        MI = {}
        for sc in scs:
            df, raw = carrega(sc, proto)
            l4c = pd.Series(df.l4).value_counts().to_dict()
            dfc, frac_aprox = corrige(df, raw); del raw
            info[f"{proto}|{sc}"] = dict(l4=l4c, fluxos=len(df), frac_media_aproximada=frac_aprox,
                                         icmp_por_classe=df[df.l4 == 1].Attack_Type.value_counts().to_dict())
            variantes = {"V0": df, "V1": dfc}
            tem_icmp = bool((df.l4 == 1).any())
            if tem_icmp:
                variantes["V2"] = dfc[dfc.l4 != 1]
            if proto == "zenoh" and grupo == "classico":
                variantes["V1u"] = dfc.assign(Attack_Type=dfc.Attack_Type.astype(str).replace({"DoS-Heavy": "DoS", "DoS-Light": "DoS"}))
            for v, d in variantes.items():
                d = d.assign(Attack_Type=d.Attack_Type.astype(str))
                MI[(v, sc)] = mi_de(d, cols, sorted(d.Attack_Type.unique()))
            if not tem_icmp:
                MI[("V2", sc)] = MI[("V1", sc)]                     # sem ICMP, V2 é o mesmo dado de V1
            print(grupo, proto, sc, info[f"{proto}|{sc}"], flush=True)
            del df, dfc, variantes
        for v in sorted({k[0] for k in MI}):
            for a, b, nome in pares:
                if (v, a) not in MI or (v, b) not in MI:
                    continue
                ka, kb = (v, a), (v, b)
                A, B = MI[ka], MI[kb]
                for c in sorted(set(A) & set(B)):
                    ma, mb = A[c].mean(0), B[c].mean(0)
                    ta, tb = topk(ma, cols), topk(mb, cols)
                    js = [jac(topk(A[c][i], cols), topk(B[c][i], cols)) for i in range(len(SE))]
                    bb, na, nb = base(ma, mb)
                    rows.append(dict(grupo=grupo, variante=v, protocolo=proto, par=nome, classe=c, jaccard=jac(ta, tb), base=bb,
                                     n_mi_pos_a=na, n_mi_pos_b=nb, jaccard_semente_media=float(np.mean(js)), jaccard_semente_dp=float(np.std(js, ddof=1)),
                                     comuns=", ".join(sorted(set(ta) & set(tb)))))
                    tops[f"{grupo}|{v}|{proto}|{a}|{c}"] = ta; tops[f"{grupo}|{v}|{proto}|{b}|{c}"] = tb
o = pd.DataFrame(rows); o.to_csv(f"{OUT}/mi2_jaccard.csv", index=False)
json.dump(dict(top10=tops, info=info), open(f"{OUT}/mi2_top10.json", "w"), indent=1, default=str)
pd.set_option("display.width", 250); pd.set_option("display.max_rows", 500)
print(o.groupby(["grupo", "variante", "protocolo", "par"])[["jaccard", "base", "jaccard_semente_media", "jaccard_semente_dp", "n_mi_pos_a", "n_mi_pos_b"]].mean().round(3).to_string())
print(o.pivot_table(index=["grupo", "protocolo", "classe"], columns=["variante", "par"], values="jaccard").round(2).to_string())
print("MI2_FIM")
