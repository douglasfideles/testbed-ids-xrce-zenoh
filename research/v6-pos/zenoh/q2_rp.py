# Pergunta 2: RF treinado no D2: Benign do D1-r2 previsto como RoguePublisher. Quais fluxos, de que nó, quando, com que features,
# e o que no D2 leva o RF a essa fronteira. Mais a decomposição por classe de (RF D2 − RF D1) e (XGB D2 − XGB D1).
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, pandas as pd
import ztr as Z
SEEDS = Z.avail(); print("sementes disponíveis:", SEEDS)

pd.set_option("display.width", 260); pd.set_option("display.max_columns", 40); pd.set_option("display.max_colwidth", 80)
r2, r2m = Z.load("D1-r2"); d2, d2m = Z.load("D2-wifi-v6f"); d1, d1m = Z.load("D1-v6")
classes = sorted(r2.Attack_Type.unique()); idx = {c: i for i, c in enumerate(classes)}; iB, iR = idx["Benign"], idx["RoguePublisher"]
y = r2.Attack_Type.map(idx).to_numpy()
P = {s: np.load(f"{Z.OUT}/preds/orig-seed-{s}.npz") for s in SEEDS}
INFO = {s: json.load(open(f"{Z.OUT}/preds/orig-seed-{s}.info.json")) for s in SEEDS}

# 1) quais fluxos e se são os mesmos entre sementes
bad = {s: set(np.flatnonzero((P[s]["pred|RandomForest|D2-wifi-v6f->D1-r2"] == iR) & (y == iB)).tolist()) for s in SEEDS}
print("Benign -> RoguePublisher (RF D2) por semente:", {s: len(b) for s, b in bad.items()})
allb = sorted(set.union(*bad.values())); inter = set.intersection(*[b for b in bad.values() if len(b) > 5])
print("união", len(allb), "| interseção das sementes com >5:", len(inter))
cnt = pd.Series({i: sum(i in b for b in bad.values()) for i in allb})
print("em quantas sementes cada fluxo erra:", cnt.value_counts().sort_index().to_dict())
for s in SEEDS:
    print(f"  semente {s}: Benign->RP XGB D2 {int(((P[s]['pred|XGBoost|D2-wifi-v6f->D1-r2'] == iR) & (y == iB)).sum())}, RF D1 {int(((P[s]['pred|RandomForest|D1-v6->D1-r2'] == iR) & (y == iB)).sum())}, RF D3 {int(((P[s]['pred|RandomForest|D3-wifi-v6f->D1-r2'] == iR) & (y == iB)).sum())}")

# 2) perfil dos fluxos errados
W = pd.read_csv("/root/analise/xai/prep-split20261210/D1-r2_zenoh.janelas.csv")
A = W[W.classe != "Benign"].sort_values("t_ini_ms")
def ctx(t):
    j = np.searchsorted(A.t_ini_ms.to_numpy(), t, side="right") - 1
    if j < 0: return "antes do 1º ataque", None
    a = A.iloc[j]; dt = (t - a.t_ini_ms) / 1000
    return f"{a.classe} (+{dt:.0f}s do início)", dt <= (a.t_fim_ms - a.t_ini_ms) / 1000 + 30
B = r2[y == iB]; Bm = r2m[y == iB]
E = r2.iloc[allb]; Em = r2m.iloc[allb]
show = ["bidirectional_packets", "bidirectional_bytes", "bidirectional_duration_ms", "src2dst_packets", "dst2src_packets",
        "src2dst_bytes", "dst2src_bytes", "bidirectional_min_ps", "bidirectional_max_ps", "src2dst_max_ps", "dst2src_max_ps",
        "bidirectional_syn_packets", "bidirectional_fin_packets", "bidirectional_rst_packets", "bidirectional_psh_packets"]
prof = pd.concat([Em[["src_ip", "src_mac", "src_port", "dst_ip", "dst_port", "bidirectional_first_seen_ms"]].reset_index(drop=True),
                  E[show].reset_index(drop=True), pd.Series(cnt.loc[allb].to_numpy(), name="n_sementes")], axis=1)
prof["contexto"] = [ctx(t)[0] for t in prof.bidirectional_first_seen_ms]
prof["dentro_janela_ataque"] = [ctx(t)[1] for t in prof.bidirectional_first_seen_ms]
prof["hora_utc"] = pd.to_datetime(prof.bidirectional_first_seen_ms, unit="ms").dt.strftime("%m-%d %H:%M:%S")
prof.to_csv(f"{Z.OUT}/q2_fluxos_errados.csv", index=False)
print("\n=== fluxos Benign do D1-r2 previstos RoguePublisher (união das sementes)")
print(prof.drop(columns=["bidirectional_first_seen_ms"]).to_string())
print("\nsrc_ip:", prof.src_ip.value_counts().to_dict(), "| dst_ip:", prof.dst_ip.value_counts().to_dict(),
      "| src_port==7447:", int((prof.src_port == 7447).sum()), "| dentro de janela de ataque (+30 s):", prof.dentro_janela_ataque.value_counts().to_dict())
print("contexto (classe do ataque anterior):", prof.contexto.str.split(" ").str[0].value_counts().to_dict())
print("Benign do D1-r2 por orientação: src_port==7447", int((Bm.src_port == 7447).sum()), "de", len(Bm))

# 3) features do RF: impureza e permutação
imp = pd.DataFrame({s: INFO[s]["RandomForest|D2-wifi-v6f|importancia"] for s in SEEDS}).mean(1).sort_values(ascending=False)
print("\n=== importância (impureza) do RF D2, média das sementes, 15 primeiras:"); print(imp.head(15).round(4).to_string())
pm = INFO[SEEDS[0]]["perm_rf_d2_benign_para_rp"]
pmd = pd.Series(pm["por_feature"]).sort_values()
print(f"\npermutação (semente {SEEDS[0]}): Benign->RP com a feature embaralhada nos Benign+RP do D1-r2; base {pm['base']}")
print("menores (a feature sustenta o erro):", pmd.head(12).to_dict()); print("maiores:", pmd.tail(5).to_dict())
top = list(dict.fromkeys(list(imp.head(10).index) + list(pmd.head(6).index)))

# 4) comparação de distribuições: RP e Benign do treino do D2 e do D1-v6, Benign do D1-r2 inteiro, fluxos errados
def q(df):
    return df[top].quantile([0.05, 0.5, 0.95]).T.round(1).astype(str).agg(" / ".join, axis=1)
d2tr = d2[d2.split == "train"]; d1tr = d1[d1.split == "train"]; d2trm = d2m[d2.split == "train"]
G = pd.DataFrame({"D2 RP treino": q(d2tr[d2tr.Attack_Type == "RoguePublisher"]), "D2 Benign treino": q(d2tr[d2tr.Attack_Type == "Benign"]),
                  "D1-v6 RP treino": q(d1tr[d1tr.Attack_Type == "RoguePublisher"]), "D1-v6 Benign treino": q(d1tr[d1tr.Attack_Type == "Benign"]),
                  "D1-r2 Benign": q(B), "errados": q(E)})
print("\n=== quantis 5 / 50 / 95 %"); print(G.to_string())
# orientação dos RP do D2: 27 fluxos broker->atacante
rp2 = d2m[d2.Attack_Type.to_numpy() == "RoguePublisher"]
print("\nRP do D2 por orientação: src_port==7447", int((rp2.src_port == 7447).sum()), "de", len(rp2), "| treino:", int(((d2trm.src_port == 7447) & (d2tr.Attack_Type == "RoguePublisher").to_numpy()).sum()))
rpd1 = d1m[d1.Attack_Type.to_numpy() == "RoguePublisher"]; print("RP do D1-v6 por orientação: src_port==7447", int((rpd1.src_port == 7447).sum()), "de", len(rpd1))

# 5) vizinhos mais próximos no treino do D2 (log1p das features top; DoS amostrado)
from sklearn.neighbors import NearestNeighbors
rng = np.random.default_rng(0)
mk = (d2tr.Attack_Type != "DoS").to_numpy(); dos_i = np.flatnonzero(~mk); keep = np.concatenate([np.flatnonzero(mk), rng.choice(dos_i, 50000, replace=False)])
Xr = np.log1p(np.clip(d2tr[top].to_numpy(float)[keep], 0, None)); yr = d2tr.Attack_Type.to_numpy()[keep]; orr = (d2trm.src_port.to_numpy()[keep] == 7447)
nn = NearestNeighbors(n_neighbors=5).fit(Xr)
for nm, D_, Dm_ in [("errados", E, Em), ("Benign D1-r2 certos (amostra 300)", B.drop(index=E.index, errors="ignore").sample(300, random_state=0), None)]:
    dist, ind = nn.kneighbors(np.log1p(np.clip(D_[top].to_numpy(float), 0, None)))
    lab = pd.Series(yr[ind[:, 0]]).value_counts().to_dict(); lab5 = pd.Series(yr[ind].ravel()).value_counts().to_dict()
    print(f"\nvizinho mais próximo no treino do D2 ({nm}): {lab} | 5 vizinhos: {lab5} | dist mediana {np.median(dist[:, 0]):.3f}"
          f" | vizinho RP com src_port 7447: {int(((yr[ind[:, 0]] == 'RoguePublisher') & orr[ind[:, 0]]).sum())}")

# 6) decomposição por classe da diferença para o piso: ΔF1_c / 7
rows = []
for s in SEEDS:
    c = pd.read_csv(f"{Z.OUT}/preds/orig-seed-{s}.csv"); c = c[c.teste == "D1-r2"].set_index(["modelo", "treino"])
    for model in ["RandomForest", "XGBoost"]:
        for tr in ["D2-wifi-v6f", "D3-wifi-v6f"]:
            d = (c.loc[(model, tr), classes] - c.loc[(model, "D1-v6"), classes]) / len(classes)
            rows.append(dict(semente=s, modelo=model, treino=tr, delta_macro=float(d.sum()), **d.to_dict()))
Dc = pd.DataFrame(rows); Dc.to_csv(f"{Z.OUT}/q2_decomposicao.csv", index=False)
print("\n=== decomposição de Δmacro (treino − piso) em ΔF1_c/7, por semente"); print(Dc.round(4).to_string())
print(Dc.groupby(["modelo", "treino"]).mean(numeric_only=True).drop(columns="semente").round(4).to_string())
Z.log("Q2_FIM")
