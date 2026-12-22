#!/usr/bin/env python3
# =====================================================================
# Comparação estatística D1 (real) × D2 (emulado), 36 h, datasets limpos.
#
# 1) DISTRIBUIÇÕES por classe: intervalo entre pacotes do fluxo (média e desvio),
#    tamanho médio do pacote e pacotes por fluxo. Para cada par D1×D2:
#      - KS de duas amostras (estatística D e p-valor);
#      - Wasserstein-1 (W, na unidade da feature) e W relativo = W / média do D1.
#    Com milhões de fluxos qualquer diferença dá p ≈ 0. Por isso a referência é a
#    VARIAÇÃO INTERNA: o mesmo D entre metades do próprio cenário (janelas pares ×
#    ímpares; no benigno, blocos de 10 min pares × ímpares), no D1 e no D2.
#    D(D1,D2) <= max(D interno) => a emulação difere do real tanto quanto o real
#    difere de si mesmo.
# 2) VOLUME POR JANELA: fluxos e pacotes de cada classe de ataque em cada janela,
#    casando a janela do D1 com a do D2 pela classe e pelo início (<= 60 s; os dois
#    estão na mesma linha do tempo). Razão D2/D1 por janela.
# 3) BENIGNO A CADA 10 MIN: pacotes nó <-> broker por bloco, D2/D1. O fluxo benigno
#    (corte de 120 s) é repartido entre os blocos pela fração do tempo em cada um.
#
# Uso: stat_compare.py --proto xrce|zenoh --out <dir>   (lê datasets-limpos/D1,D2)
# Saída: <dir>/distribuicoes-<p>.csv, quantis-<p>.csv, janelas-<p>.csv, benigno10min-<p>.csv, stat-<p>.json
# =====================================================================
import argparse, datetime as dt, glob, json, os, re, time
import numpy as np, pandas as pd
from scipy import stats

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TZ = dt.timezone(dt.timedelta(hours=-3))       # rótulos em hora de Brasília (D1 e D2 .v)
LABELS_D1 = {"xrce": "labels/run4/labels-xrce-3d.csv",
             "zenoh": "labels/run5/labels-zenoh-3d.validas.csv"}
D2_BASE = "d2-emulation/runs/d2-n12-v2/{p}"
SVC = {"xrce": (17, 8888), "zenoh": (6, 7447)}  # serviço: (proto IP, porta)
COLS = ["src_ip", "dst_ip", "src_port", "dst_port", "protocol",
        "bidirectional_first_seen_ms", "bidirectional_last_seen_ms",
        "bidirectional_packets", "bidirectional_bytes", "bidirectional_mean_ps",
        "bidirectional_mean_piat_ms", "bidirectional_stddev_piat_ms", "Attack_Type"]
FEATURES = [  # (coluna, rótulo, mínimo de pacotes no fluxo para a feature existir)
    ("bidirectional_mean_piat_ms", "Intervalo médio entre pacotes (ms)", 2),
    ("bidirectional_stddev_piat_ms", "Desvio do intervalo (ms)", 3),
    ("bidirectional_mean_ps", "Tamanho médio do pacote (B)", 1),
    ("bidirectional_packets", "Pacotes por fluxo", 1),
]
ATTACKS = ["DoS-Heavy", "DoS-Light", "Fuzzing", "Scan", "DiscoveryFlood", "RoguePublisher"]
NOMINAL = 120; TOL = 10; MATCH = 60; BIN = 600


def load_windows(paths):
    rows = []
    for p in paths:
        for r in pd.read_csv(p).itertuples():
            ini = dt.datetime.fromisoformat(r.inicio).replace(tzinfo=TZ).timestamp()
            fim = dt.datetime.fromisoformat(r.fim).replace(tzinfo=TZ).timestamp()
            rows.append((ini, max(fim, ini + NOMINAL), r.rotulo.replace("ATTACK-", "")))
    w = pd.DataFrame(rows, columns=["ini", "fim", "classe"]).sort_values("ini")
    w["k"] = w.groupby("classe").cumcount()          # ordem da janela dentro da classe
    return w.reset_index(drop=True)


def load_flows(path, proto):
    df = pd.read_csv(path, usecols=COLS, dtype={"src_ip": str, "dst_ip": str})
    l4, port = SVC[proto]
    benign = df["Attack_Type"] == "Benign"
    svc = (df["protocol"] == l4) & ((df["src_port"] == port) | (df["dst_port"] == port))
    df["classe"] = df["Attack_Type"]
    df.loc[benign & svc, "classe"] = "Benign nó↔broker"
    df.loc[benign & ~svc, "classe"] = "Benign descoberta"
    df["t"] = df["bidirectional_first_seen_ms"] / 1000.0
    df["t1"] = df["bidirectional_last_seen_ms"] / 1000.0
    return df


def assign_windows(df, wins):
    """Coluna 'win' = índice (em wins) da janela da mesma classe que contém o fluxo."""
    df["win"] = -1
    for c in ATTACKS:
        w = wins[wins["classe"] == c]
        if w.empty:
            continue
        m = (df["classe"] == c).to_numpy()
        t = df.loc[m, "t"].to_numpy()
        i = np.searchsorted(w["ini"].to_numpy(), t + TOL, side="right") - 1
        ok = (i >= 0) & (t <= w["fim"].to_numpy()[np.clip(i, 0, None)] + TOL)
        df.loc[m, "win"] = np.where(ok, w.index.to_numpy()[np.clip(i, 0, None)], -1)
    # ordem da janela DENTRO da classe (o índice global tem a periodicidade do cronograma)
    df["wk"] = df["win"].map(wins["k"]).fillna(-1).astype(np.int64)
    return df


def match_windows(w1, w2):
    """Pares (índice D1, índice D2) da mesma classe com início a <= MATCH s."""
    pairs = []
    for c in w1["classe"].unique():
        a = w1[w1["classe"] == c]; b = w2[w2["classe"] == c]
        if b.empty:
            continue
        bs = b["ini"].to_numpy()
        for i1, r in a.iterrows():
            j = int(np.argmin(np.abs(bs - r.ini)))
            if abs(bs[j] - r.ini) <= MATCH:
                pairs.append((i1, b.index[j], c, r.ini))
    return pd.DataFrame(pairs, columns=["w1", "w2", "classe", "ini"])


def ks_w(a, b):
    if len(a) < 2 or len(b) < 2:
        return dict(D=np.nan, p=np.nan, W=np.nan)
    if np.all(a == a[0]) and np.all(b == b[0]):
        return dict(D=float(a[0] != b[0]), p=np.nan, W=float(abs(a[0] - b[0])))
    k = stats.ks_2samp(a, b, method="asymp")
    return dict(D=float(k.statistic), p=float(k.pvalue), W=float(stats.wasserstein_distance(a, b)))


def halves(df, cls):
    """Divide os fluxos de uma classe em duas metades 'independentes' do mesmo cenário."""
    if cls.startswith("Benign"):
        key = (df["t"] // BIN).astype(np.int64) % 2         # blocos de 10 min pares/ímpares
    else:
        key = df["wk"] % 2                                   # janelas pares/ímpares da classe
    return df[key == 0], df[key == 1]


SEM_DF = "Benign nó↔broker sem DF"
MIN_N = 20          # abaixo disso a feature não é comparada


def mark_df_overlap(df, wins):
    """dfov = fluxo benigno que encosta numa janela de DiscoveryFlood do D1 (de 30 s antes
    até 120 s depois: no D1 os ESP32 caem do Wi-Fi por 90–120 s e reconectam)."""
    w = wins[wins["classe"] == "DiscoveryFlood"].sort_values("ini")
    lo = w["ini"].to_numpy() - 30; hi = w["fim"].to_numpy() + 120
    t0, t1 = df["t"].to_numpy(), df["t1"].to_numpy()
    i = np.searchsorted(lo, t1, side="right") - 1
    df["dfov"] = (i >= 0) & (hi[np.clip(i, 0, None)] >= t0)
    return df


def subset(d, cls):
    if cls == SEM_DF:
        return d[(d["classe"] == "Benign nó↔broker") & ~d["dfov"]]
    a = d[d["classe"] == cls]
    return a if cls.startswith("Benign") else a[a["win"] >= 0]


def verdict(D, Dint, Wrel, n1, n2):
    if min(n1, n2) < MIN_N or not np.isfinite(D):
        return "n/a"
    if D <= Dint:
        return "equivalente"            # D1×D2 não difere mais que o cenário de si mesmo
    if np.isfinite(Wrel) and Wrel <= 0.05:
        return "desvio < 5%"            # forma difere, magnitude pequena
    return "diferente"


QS = np.arange(0, 100.5, 0.5)     # percentis salvos para as curvas de distribuição


def distributions(d1, d2, quant):
    out = []
    classes = ["Benign nó↔broker", SEM_DF, "Benign descoberta"] + ATTACKS
    for cls in classes:
        a1 = subset(d1, cls); a2 = subset(d2, cls)
        for col, lab, minp in FEATURES:
            # 2 casas: tira o ruído de ponto flutuante (o KS trata 86,2290 ≠ 86,2289)
            x1 = np.round(a1.loc[a1["bidirectional_packets"] >= minp, col].to_numpy(float), 2)
            x2 = np.round(a2.loc[a2["bidirectional_packets"] >= minp, col].to_numpy(float), 2)
            if len(x1) == 0 and len(x2) == 0:
                continue
            for cen, x in (("D1", x1), ("D2", x2)):
                if len(x):
                    quant.append(pd.DataFrame({"classe": cls, "feature": lab, "cenario": cen,
                                               "percentil": QS, "valor": np.percentile(x, QS)}))
            r = ks_w(x1, x2)
            base = []
            for a in (a1, a2):
                h0, h1 = halves(a[a["bidirectional_packets"] >= minp], cls)
                base.append(ks_w(np.round(h0[col].to_numpy(float), 2),
                                 np.round(h1[col].to_numpy(float), 2))["D"])
            m1 = float(np.mean(x1)) if len(x1) else np.nan
            out.append(dict(
                classe=cls, feature=lab, n_D1=len(x1), n_D2=len(x2),
                med_D1=float(np.median(x1)) if len(x1) else np.nan,
                med_D2=float(np.median(x2)) if len(x2) else np.nan,
                p10_D1=float(np.percentile(x1, 10)) if len(x1) else np.nan,
                p90_D1=float(np.percentile(x1, 90)) if len(x1) else np.nan,
                p10_D2=float(np.percentile(x2, 10)) if len(x2) else np.nan,
                p90_D2=float(np.percentile(x2, 90)) if len(x2) else np.nan,
                KS_D=r["D"], KS_p=r["p"], W=r["W"],
                W_rel=r["W"] / m1 if m1 and np.isfinite(m1) and m1 != 0 else np.nan,
                D_interno_D1=base[0], D_interno_D2=base[1],
                degenerada=bool(len(x1) and len(x2) and np.ptp(x1) == 0 and np.ptp(x2) == 0),
            ))
            o = out[-1]
            o["veredito"] = verdict(o["KS_D"], np.nanmax([base[0], base[1], 0.0]), o["W_rel"],
                                    len(x1), len(x2))
    return pd.DataFrame(out)


def per_window(d1, d2, w1, w2, pairs):
    g1 = d1[d1["win"] >= 0].groupby("win").agg(fl=("t", "size"), pk=("bidirectional_packets", "sum"))
    g2 = d2[d2["win"] >= 0].groupby("win").agg(fl=("t", "size"), pk=("bidirectional_packets", "sum"))
    p = pairs.copy()
    p["fluxos_D1"] = p["w1"].map(g1["fl"]).fillna(0).astype(int)
    p["fluxos_D2"] = p["w2"].map(g2["fl"]).fillna(0).astype(int)
    p["pacotes_D1"] = p["w1"].map(g1["pk"]).fillna(0).astype(int)
    p["pacotes_D2"] = p["w2"].map(g2["pk"]).fillna(0).astype(int)
    p["razao_fluxos"] = p["fluxos_D2"] / p["fluxos_D1"].replace(0, np.nan)
    p["razao_pacotes"] = p["pacotes_D2"] / p["pacotes_D1"].replace(0, np.nan)
    p["inicio"] = pd.to_datetime(p["ini"], unit="s", utc=True).dt.tz_convert("America/Sao_Paulo")
    return p[p["classe"].isin(ATTACKS)].drop(columns=["ini"])


def benign_bins(df):
    """Pacotes nó<->broker por bloco de 10 min, repartindo cada fluxo pelo tempo."""
    b = df[df["classe"] == "Benign nó↔broker"]
    t0, t1, pk = b["t"].to_numpy(), b["t1"].to_numpy(), b["bidirectional_packets"].to_numpy(float)
    dur = np.maximum(t1 - t0, 1e-3)
    acc = {}
    k0 = (t0 // BIN).astype(np.int64); k1 = (t1 // BIN).astype(np.int64)
    for kk in range(0, int((k1 - k0).max()) + 1):
        k = k0 + kk
        lo = np.maximum(t0, k * BIN); hi = np.minimum(t1, (k + 1) * BIN)
        frac = np.where(k <= k1, np.clip(hi - lo, 0, None) / dur, 0.0)
        frac = np.where(t1 - t0 < 1e-3, float(kk == 0), frac)
        s = pd.Series(pk * frac).groupby(k).sum()
        for key, v in s.items():
            acc[key] = acc.get(key, 0.0) + v
    return pd.Series(acc).sort_index()


def summarize_ratio(x):
    x = x.dropna().to_numpy()
    if len(x) == 0:
        return {}
    return dict(n=int(len(x)), mediana=float(np.median(x)), p10=float(np.percentile(x, 10)),
                p90=float(np.percentile(x, 90)), min=float(x.min()), max=float(x.max()),
                dentro_10pct=float(np.mean(np.abs(x - 1) <= 0.10)))


def label_files(globs, p):
    """Arquivos de rótulo das fatias; ignora cópias guardadas (slice9.instavel, f2.bug-rst, f3.falha...)."""
    out = []
    for g in globs.split(","):
        out += [f for f in glob.glob(g.format(p=p))
                if not re.search(r"/slice\d+\.", f) and not re.search(r"/f\d+\.", f)]
    return sorted(set(out))


def keep_nodes(df, octets, proto):
    """Zoom: o benigno fica só com os fluxos dos nós cujo IP termina nos octetos dados
    (no D3, os nós 1-3 têm os IPs do D1); os ataques ficam inteiros."""
    ipb = "10.0.0" if proto == "xrce" else "10.0.1"
    ips = {f"{ipb}.{o}" for o in octets}
    ben = df["Attack_Type"] == "Benign"
    node = df["src_ip"].isin(ips) | df["dst_ip"].isin(ips)
    return df[~ben | node].copy()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proto", choices=("xrce", "zenoh"), required=True)
    ap.add_argument("--out", required=True)
    # padrão = D1 (A) × D2 (B). Para o D3: --b-data datasets-limpos/D3-36h/dataset-{p}.csv
    # --b-labels '<glob1>,<glob2>' --b-nodes d1 --tag -d3   (as colunas continuam "D1"/"D2" = A/B)
    ap.add_argument("--a-data", default="datasets-limpos/D1/dataset-{p}.csv")
    ap.add_argument("--a-labels", default=None, help="glob(s) dos rótulos do cenário A (padrão: D1)")
    ap.add_argument("--b-data", default="datasets-limpos/D2/dataset-{p}.csv")
    ap.add_argument("--b-labels", default=os.path.join(D2_BASE, "slice*", "labels", "labels-{p}-emu.v.csv"))
    ap.add_argument("--b-nodes", default=None, help="'d1' ou octetos separados por vírgula: zoom no benigno de B")
    ap.add_argument("--tag", default="", help="sufixo dos arquivos de saída")
    a = ap.parse_args(); p = a.proto; tag = a.tag
    os.makedirs(a.out, exist_ok=True); T = time.time()
    os.chdir(ROOT)

    w1 = load_windows(label_files(a.a_labels, p) if a.a_labels else [LABELS_D1[p]])
    w2 = load_windows(label_files(a.b_labels, p))
    pairs = match_windows(w1, w2)
    print(p, "janelas A", len(w1), "B", len(w2), "casadas", len(pairs), "%.0fs" % (time.time() - T), flush=True)

    d1 = mark_df_overlap(assign_windows(load_flows(a.a_data.format(p=p), p), w1), w1)
    print(p, "A carregado", len(d1), "%.0fs" % (time.time() - T), flush=True)
    # mesmas janelas de DF de A nos dois (mesma linha do tempo): recorte idêntico
    d2 = load_flows(a.b_data.format(p=p), p)
    if a.b_nodes:
        oct_ = ({"xrce": (103, 109, 105), "zenoh": (107, 104, 109)}[p] if a.b_nodes == "d1"
                else tuple(int(o) for o in a.b_nodes.split(",")))
        d2 = keep_nodes(d2, oct_, p)
    d2 = mark_df_overlap(assign_windows(d2, w2), w1)
    print(p, "B carregado", len(d2), "%.0fs" % (time.time() - T), flush=True)

    cover = {}
    for nm, d in (("D1", d1), ("D2", d2)):
        att = d[d["classe"].isin(ATTACKS)]
        cover[nm] = {c: float((att.loc[att["classe"] == c, "win"] >= 0).mean()) for c in ATTACKS
                     if (att["classe"] == c).any()}

    quant = []
    dist = distributions(d1, d2, quant)
    dist.to_csv(os.path.join(a.out, f"distribuicoes-{p}{tag}.csv"), index=False)
    pd.concat(quant).to_csv(os.path.join(a.out, f"quantis-{p}{tag}.csv"), index=False)
    pw = per_window(d1, d2, w1, w2, pairs)
    pw.to_csv(os.path.join(a.out, f"janelas-{p}{tag}.csv"), index=False)

    b1 = benign_bins(d1); b2 = benign_bins(d2)
    bb = pd.DataFrame({"pacotes_D1": b1, "pacotes_D2": b2}).fillna(0)
    bb["inicio"] = pd.to_datetime(bb.index * BIN, unit="s", utc=True).tz_convert("America/Sao_Paulo")
    # blocos válidos: os dois cenários cobrem o bloco inteiro (fora das bordas e das lacunas)
    bb["valido"] = (bb["pacotes_D1"] > 0.5 * bb["pacotes_D1"].median()) & \
                   (bb["pacotes_D2"] > 0.5 * bb["pacotes_D2"].median())
    bb["razao"] = bb["pacotes_D2"] / bb["pacotes_D1"].replace(0, np.nan)
    # bloco com DiscoveryFlood do D1 (efeito físico no Wi-Fi)
    df_w = w1[w1["classe"] == "DiscoveryFlood"]
    starts = bb.index.to_numpy() * BIN
    bb["tem_DF"] = [bool(((df_w["ini"] < s + BIN) & (df_w["fim"] > s)).any()) for s in starts]
    bb.to_csv(os.path.join(a.out, f"benigno10min-{p}{tag}.csv"), index_label="bloco")

    v = bb[bb["valido"]]
    res = dict(
        protocolo=p, janelas_D1=len(w1), janelas_D2=len(w2), janelas_casadas=len(pairs),
        benigno_no_broker_fluxos=dict(
            D1=int((d1["classe"] == "Benign nó↔broker").sum()),
            D1_encostam_em_DF=int(((d1["classe"] == "Benign nó↔broker") & d1["dfov"]).sum()),
            D2=int((d2["classe"] == "Benign nó↔broker").sum()),
            D2_encostam_em_DF=int(((d2["classe"] == "Benign nó↔broker") & d2["dfov"]).sum())),
        cobertura_fluxos_de_ataque_em_janela=cover,
        razao_por_janela={c: {"fluxos": summarize_ratio(pw.loc[pw["classe"] == c, "razao_fluxos"]),
                              "pacotes": summarize_ratio(pw.loc[pw["classe"] == c, "razao_pacotes"])}
                          for c in ATTACKS},
        benigno_10min=dict(blocos_validos=int(len(v)), blocos_total=int(len(bb)),
                           todos=summarize_ratio(v["razao"]),
                           sem_DF=summarize_ratio(v.loc[~v["tem_DF"], "razao"]),
                           com_DF=summarize_ratio(v.loc[v["tem_DF"], "razao"])),
        segundos=round(time.time() - T, 1),
    )
    json.dump(res, open(os.path.join(a.out, f"stat-{p}{tag}.json"), "w"), indent=1, ensure_ascii=False, default=str)
    print(p, "pronto em %.0fs" % (time.time() - T))


if __name__ == "__main__":
    main()
