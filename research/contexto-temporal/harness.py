#!/usr/bin/env python3
"""Avaliador FIXO do estudo de contexto temporal (o "benchmark" do ciclo estilo ScientistTwo).

Nenhum agente edita este arquivo. Cada ideia é um módulo Python com

    from ctxlib import window_agg, damped_stats, group_codes   # opcional
    def features(ctx: pd.DataFrame) -> pd.DataFrame   # mesmas linhas e ordem de ctx; só colunas novas
    USE_BASE = True                                     # opcional: False descarta as features por fluxo

ctx tem as features por fluxo (33 XRCE-DDS / 57 Zenoh) e as CHAVES t_start, t_end (ms), src_ip, dst_ip,
src_mac, dst_mac (códigos inteiros), src_port, dst_port, l4, rede. Rótulo, janela e split NUNCA chegam ao módulo.

Regras conferidas aqui (a ideia é reprovada se falhar):
  causalidade  a decisão sobre um fluxo sai quando ele termina (t_end). Recalcula-se tudo sobre a tabela
               cortada em t_end <= T (3 cortes); as linhas que sobram têm de dar exatamente o mesmo valor.
  tempo        nenhuma feature nova pode ser um relógio: |Spearman(feature, t_end)| <= 0,90 no Benign.
  chaves       nenhuma feature nova pode ser cópia (bijeção) de uma chave.
  (a regra "o contexto não atravessa redes/fatias" é de revisão de código: use sempre `rede` na chave do grupo;
   group_codes, window_agg e damped_stats do ctxlib já fazem isso.)

Duas campanhas, cada uma com as suas classes (a nota final é a média das duas):
  classico   8 classes (DoS, Scan, Fuzzing, MitM...). Cenários D1, D2-wifi (desenvolvimento), D1-r2, D3-wifi (held-out).
             Células treino→teste usam o split 70/30 por janela de cada cenário (como o transfer_xai.py).
  netsecbed  ataques de protocolo (7 no XRCE-DDS, 6 no Zenoh). Físico = D1-proto, emulado = NetSecBed-wifi.
             Não há réplica física, então cada cenário é dividido em duas metades que nunca se misturam:
               D1-proto#par / D1-proto#impar      janelas de índice par / ímpar (ordem no tempo, por classe)
               NetSecBed-wifi#A / NetSecBed-wifi#B  fatias (redes) 1-2 / 3-4
             Desenvolvimento usa #par e #A; held-out usa #impar e #B. Nas células cruzadas o modelo treina em
             TODOS os fluxos da metade de treino e é testado em TODOS os da metade de teste.

Células
  desenvolvimento  classico: D1→D1, D1→D2-wifi, D2-wifi→D1, D2-wifi→D2-wifi
                   netsecbed: D1-proto#par→NetSecBed-wifi#A, NetSecBed-wifi#A→D1-proto#par
  held-out         classico: D1→D1-r2, D2-wifi→D1-r2, D3-wifi→D1-r2, D3-wifi→D1, D1→D3-wifi, D1-r2→D1-r2
                   netsecbed: #par→#impar e #impar→#par (piso do físico), #A→#impar, #par→#B, #B→#impar, #impar→#B

Modos
  subset   desenvolvimento; até 2.000 fluxos de treino e de teste por janela; XGBoost, 1 semente; IC 200.
  ablate   desenvolvimento; até 5.000 fluxos de treino e de teste por janela; XGBoost, 3 sementes; IC 200.
           Para ablações e experimentos de réplica: mais estável que a fatia, bem mais barato que o completo.
  full     desenvolvimento; até 20.000 fluxos de treino por janela, teste inteiro; XGBoost + RF, 3 sementes;
           IC 500; controle A-perm no D1 (rótulos de treino permutados entre janelas: tem de cair para o acaso).
  diag     não treina nada: para cada metade de desenvolvimento e cada classe, nº de fluxos e p10/p50/p90 de
           cada feature (por fluxo e novas). É o "olho" dos agentes sobre os dados; o held-out não aparece.
  heldout  células held-out, mesma configuração do full. Para ideias dos agentes, UMA vez por ideia
           (quem controla é o remote.py, pelo ledger).

Nota "score" = média, entre as duas campanhas, do macro-F1 médio das células (média de modelos e sementes).
O macro-F1 de uma célula é a média do F1 das classes que têm fluxos no teste.
Saída: <out-dir>/<modo>-<proto>.json
Uso: harness.py ideas/minha_ideia.py --mode subset --proto xrce [--name minha_ideia] [--out-dir runs/minha_ideia]
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import importlib.util
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "processing"))
import transfer_xai as tx  # noqa: E402  (mesmos parâmetros de modelo e o mesmo bootstrap por janela)

PREP = tx.ROOT / "xai" / "prep-ctx"
KEYS = ["t_start", "t_end", "src_ip", "dst_ip", "src_mac", "dst_mac", "src_port", "dst_port", "l4", "rede"]
SEEDS = [20261123, 1, 2]
PAR, IMPAR, WA, WB = "D1-proto#par", "D1-proto#impar", "NetSecBed-wifi#A", "NetSecBed-wifi#B"
DEV = {"classico": [("D1", "D1", "split"), ("D1", "D2-wifi", "split"), ("D2-wifi", "D1", "split"),
                    ("D2-wifi", "D2-wifi", "split")],
       "netsecbed": [(PAR, WA, "all"), (WA, PAR, "all")]}
HELD = {"classico": [("D1", "D1-r2", "split"), ("D2-wifi", "D1-r2", "split"), ("D3-wifi", "D1-r2", "split"),
                     ("D3-wifi", "D1", "split"), ("D1", "D3-wifi", "split"), ("D1-r2", "D1-r2", "split")],
        "netsecbed": [(PAR, IMPAR, "all"), (IMPAR, PAR, "all"), (WA, IMPAR, "all"), (PAR, WB, "all"),
                      (WB, IMPAR, "all"), (IMPAR, WB, "all")]}
RULE_SCEN = ("D1", "D2-wifi", "D1-proto", "NetSecBed-wifi")
MODE = {
    "subset": dict(cells=DEV, cap_tr=2000, cap_te=2000, models=["xgb"], seeds=SEEDS[:1], n_boot=200, controls=False),
    "diag": dict(cells=DEV, cap_tr=None, cap_te=None, models=[], seeds=[], n_boot=0, controls=False),
    "ablate": dict(cells=DEV, cap_tr=5000, cap_te=5000, models=["xgb"], seeds=SEEDS, n_boot=200, controls=False),
    "full": dict(cells=DEV, cap_tr=20000, cap_te=None, models=["xgb", "rf"], seeds=SEEDS, n_boot=500, controls=True),
    "heldout": dict(cells=HELD, cap_tr=20000, cap_te=None, models=["xgb", "rf"], seeds=SEEDS, n_boot=500,
                    controls=False),
}


def log(*a) -> None:
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)


def load_idea(path: Path):
    spec = importlib.util.spec_from_file_location(f"idea_{path.stem}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert hasattr(mod, "features"), f"{path} não define features(ctx)"
    return mod


def load(scen: str, proto: str) -> pd.DataFrame:
    p = PREP / f"{scen}_{proto}.parquet"
    if not p.exists():
        raise SystemExit(f"falta {p}: rode prep_ctx.py {scen}")
    return pd.read_parquet(p)


def ctx_view(df: pd.DataFrame, proto: str) -> pd.DataFrame:
    return df[tx.base_features(proto) + KEYS].reset_index(drop=True)


def compute(mod, df: pd.DataFrame, proto: str) -> tuple[pd.DataFrame, float]:
    t = time.time()
    f = mod.features(ctx_view(df, proto))
    if f is None or f.shape[1] == 0:
        return pd.DataFrame(index=range(len(df))), time.time() - t
    assert len(f) == len(df), f"features() devolveu {len(f)} linhas para {len(df)}"
    f = f.reset_index(drop=True).astype(np.float32)
    bad = [c for c in f.columns if c in df.columns]
    assert not bad, f"colunas novas com nome já existente: {bad}"
    assert f.columns.is_unique, "nomes de coluna repetidos"
    return f, time.time() - t


def check_rules(mod, df: pd.DataFrame, proto: str, f: pd.DataFrame) -> dict:
    out = dict(causalidade="ok", tempo="ok", chaves="ok", detalhes=[])
    if f.shape[1] == 0:
        return out
    t_end = df["t_end"].to_numpy()
    for T in np.quantile(t_end, [0.25, 0.5, 0.8]):
        keep = np.flatnonzero(t_end <= T)
        fT, _ = compute(mod, df.iloc[keep], proto)
        if list(fT.columns) != list(f.columns):
            out["causalidade"] = "FALHOU"
            out["detalhes"].append("as colunas mudam quando a tabela é cortada")
            break
        a, b = f.iloc[keep].to_numpy(np.float64), fT.to_numpy(np.float64)
        same = np.isclose(a, b, rtol=1e-4, atol=1e-5) | (np.isnan(a) & np.isnan(b))
        if not same.all():
            cols = [f.columns[i] for i in np.flatnonzero(~same.all(axis=0))]
            out["causalidade"] = "FALHOU"
            out["detalhes"].append(f"corte t_end<={int(T)}: {len(cols)} colunas mudam ({cols[:5]})")
            break
        del fT, a, b
    ben = (df["Attack_Type"].astype(str) == "Benign").to_numpy()
    rk_t = pd.Series(t_end[ben]).rank().to_numpy()
    smp = np.random.default_rng(0).choice(len(df), size=min(len(df), 200_000), replace=False)
    keys_s = df[[k for k in KEYS if not k.startswith("t_")]].iloc[smp].reset_index(drop=True)
    # Uma coluna nova idêntica a uma feature ORIGINAL por fluxo (ex.: reexposta com USE_BASE = False) não é
    # identidade: está no conjunto base de todos os métodos. Sem esta isenção, bidirectional_min_ps reexposta era
    # reprovada como "cópia de l4" no D1-proto do Zenoh, onde o menor pacote coincide com TCP/UDP (falso positivo
    # corrigido em 11/12/2026).
    base_s = df[tx.base_features(proto)].iloc[smp].to_numpy(np.float32)
    for c in f.columns:
        raw = f[c].to_numpy(np.float32)[smp]
        if any(np.array_equal(raw, base_s[:, j], equal_nan=True) for j in range(base_s.shape[1])):
            continue
        v = f[c].to_numpy()[ben]
        if np.nanstd(v) > 0:
            rho = np.corrcoef(pd.Series(v).rank().to_numpy(), rk_t)[0, 1]
            if abs(rho) > 0.90:
                out["tempo"] = "FALHOU"
                out["detalhes"].append(f"{c}: Spearman com t_end no Benign = {rho:.2f}")
        fv = pd.Series(f[c].to_numpy()[smp]).fillna(-1e30)
        if fv.nunique() < 2:
            continue
        for k in keys_s.columns:      # cópia = bijeção entre a feature e a chave (na amostra)
            if keys_s[k].nunique() < 2:
                continue
            t = pd.DataFrame({"f": fv, "k": keys_s[k]})
            if t.groupby("k").f.nunique().max() == 1 and t.groupby("f").k.nunique().max() == 1:
                out["chaves"] = "FALHOU"
                out["detalhes"].append(f"{c} é cópia de {k}")
                break
    return out


class Scen:
    """Um cenário com as features da ideia já calculadas. Visões (#par, #impar, #A, #B) são máscaras de linhas."""

    def __init__(self, mod, scen: str, proto: str, rules: bool):
        self.name, self.proto = scen, proto
        df = load(scen, proto)
        f, self.sec = compute(mod, df, proto)
        self.rules = check_rules(mod, df, proto, f) if rules else None
        self.base = df[tx.base_features(proto)].to_numpy(np.float32) if getattr(mod, "USE_BASE", True) else None
        self.label = df["Attack_Type"].astype(str).to_numpy()
        self.jan = df["janela"].astype(str).to_numpy()
        self.split = df["split"].to_numpy()
        self.rede = df["rede"].to_numpy()
        self.jidx = pd.Series(self.jan).str.extract(r"(\d+)$")[0].astype(int).to_numpy()
        self.fv, self.cols = f.to_numpy(np.float32), list(f.columns)
        log(f"{proto} {scen}: {len(df)} fluxos, {len(self.cols)} features novas em {self.sec:.0f} s"
            + (f", regras {[v for k, v in self.rules.items() if k != 'detalhes']}" if rules else ""))

    def rows(self, view: str, part: str, cap, seed: int) -> np.ndarray:
        """Linhas da visão; part = train | test | all; cap = máximo de fluxos por janela (amostra com semente)."""
        m = np.ones(len(self.label), dtype=bool)
        if view == "par":
            m &= self.jidx % 2 == 0
        elif view == "impar":
            m &= self.jidx % 2 == 1
        elif view == "A":
            m &= np.isin(self.rede, (1, 2))
        elif view == "B":
            m &= np.isin(self.rede, (3, 4))
        elif view:
            raise ValueError(view)
        if part != "all":
            m &= self.split == part
        idx = np.flatnonzero(m)
        if cap is None:
            return idx
        order = np.random.default_rng(seed).permutation(len(idx))
        s = pd.Series(self.jan[idx][order])
        return np.sort(idx[order[(s.groupby(s).cumcount() < cap).to_numpy()]])

    def X(self, idx: np.ndarray) -> np.ndarray:
        parts = ([self.base[idx]] if self.base is not None else []) + ([self.fv[idx]] if self.fv.shape[1] else [])
        return np.hstack(parts) if len(parts) > 1 else parts[0]


def split_name(spec: str) -> tuple[str, str]:
    scen, _, view = spec.partition("#")
    return scen, view


def fit(kind: str, seed: int, X, y):
    from sklearn.utils.class_weight import compute_sample_weight
    present = np.unique(y)
    y_loc = np.searchsorted(present, y)
    if kind == "xgb":
        from xgboost import XGBClassifier
        m = XGBClassifier(**{**tx.XGB_PARAMS, "random_state": seed, "n_jobs": -1})
        m.fit(X, y_loc, sample_weight=compute_sample_weight("balanced", y_loc).astype(np.float32))
    else:
        from sklearn.ensemble import RandomForestClassifier
        m = RandomForestClassifier(**{**tx.RF_PARAMS, "random_state": seed, "n_jobs": -1})
        m.fit(X, y_loc)
    return m, present


def predict(m, present, X) -> np.ndarray:
    return present[np.asarray(m.predict(X)).astype(np.int64)].astype(np.int32)


def scores(y, pred, jan, classes, n_boot) -> dict:
    from sklearn.metrics import f1_score
    n = len(classes)
    present = sorted(set(y.tolist()))
    f1c = f1_score(y, pred, labels=list(range(n)), average=None, zero_division=0)
    m = {"macro": float(np.mean([f1c[c] for c in present]))}
    if n_boot:
        uj, jcode = np.unique(jan, return_inverse=True)
        cmw = np.zeros((len(uj), n, n), dtype=np.int64)
        np.add.at(cmw, (jcode, y, pred), 1)
        wcls = np.zeros(len(uj), dtype=np.int64)
        wcls[jcode] = y
        groups = [np.flatnonzero(wcls == c) for c in present]
        rng = np.random.default_rng(tx.SEED)
        boots = []
        for _ in range(n_boot):
            cm = cmw[np.concatenate([rng.choice(g, size=len(g), replace=True) for g in groups])].sum(axis=0)
            tp = np.diag(cm).astype(np.float64)
            den = 2.0 * tp + (cm.sum(axis=0) - tp) + (cm.sum(axis=1) - tp)
            boots.append(np.divide(2.0 * tp, den, out=np.zeros_like(tp), where=den > 0)[present].mean())
        m["ic"] = [float(x) for x in np.percentile(boots, [2.5, 97.5])]
    if "DoS-Heavy" in classes and "DoS-Light" in classes:
        hv, lt = classes.index("DoS-Heavy"), classes.index("DoS-Light")
        y7, p7 = np.where(y == lt, hv, y), np.where(pred == lt, hv, pred)
        m["macro_dos_unido"] = float(f1_score(y7, p7, labels=sorted(set(y7.tolist())), average=None,
                                              zero_division=0).mean())
    m["f1_classe"] = {classes[c]: round(float(f1c[c]), 4) for c in present}
    m["n_teste"] = {classes[c]: int((y == c).sum()) for c in present}
    return m


def run(mod, proto: str, mode: str) -> dict:
    cfg = MODE[mode]
    res = dict(features_novas=None, segundos_features={}, regras={}, avaliacoes=[])
    for camp, cells in cfg["cells"].items():
        names = sorted({split_name(x)[0] for c in cells for x in c[:2]})
        S = {s: Scen(mod, s, proto, rules=(mode != "heldout" and s in RULE_SCEN)) for s in names}
        res["features_novas"] = next(iter(S.values())).cols
        res["segundos_features"].update({s: round(v.sec) for s, v in S.items()})
        res["regras"].update({s: v.rules for s, v in S.items() if v.rules is not None})
        if mode == "diag":
            for spec in sorted({x for c in cells for x in c[:2]}):
                sc, view = split_name(spec)
                idx = S[sc].rows(view, "all", None, 0)
                names = (tx.base_features(proto) if S[sc].base is not None else []) + S[sc].cols
                d = pd.DataFrame(S[sc].X(idx), columns=names)
                g = d.groupby(S[sc].label[idx])
                q = {k: g.quantile(v) for k, v in (("p10", 0.1), ("p50", 0.5), ("p90", 0.9))}
                res.setdefault("diag", {})[spec] = {
                    cls: dict(n=int(n), features={f: [round(float(q[k].loc[cls, f]), 4) for k in ("p10", "p50", "p90")]
                                                  for f in names}) for cls, n in g.size().items()}
            del S
            gc.collect()
            continue
        classes = sorted({c for v in S.values() for c in np.unique(v.label)})
        code = {c: i for i, c in enumerate(classes)}
        Y = {s: np.array([code[c] for c in v.label], dtype=np.int32) for s, v in S.items()}
        for tr, how in sorted({(c[0], c[2]) for c in cells}):
            sc, view = split_name(tr)
            for seed in cfg["seeds"]:
                itr = S[sc].rows(view, "train" if how == "split" else "all", cfg["cap_tr"], seed)
                Xtr, ytr = S[sc].X(itr), Y[sc][itr]
                for kind in cfg["models"]:
                    t = time.time()
                    m, present = fit(kind, seed, Xtr, ytr)
                    msg = []
                    for te in [c[1] for c in cells if c[0] == tr and c[2] == how]:
                        tsc, tview = split_name(te)
                        ite = S[tsc].rows(tview, "test" if how == "split" else "all", cfg["cap_te"], seed)
                        s = scores(Y[tsc][ite], predict(m, present, S[tsc].X(ite)), S[tsc].jan[ite], classes,
                                   cfg["n_boot"])
                        res["avaliacoes"].append(dict(campanha=camp, celula=f"{tr}->{te}", modelo=kind, semente=seed, **s))
                        msg.append(f"{tr}->{te} {s['macro']:.3f}")
                    log(f"  {kind} semente {seed}: " + "  ".join(msg) + f"  ({time.time() - t:.0f} s)")
                    del m
                if cfg["controls"] and tr == "D1" and seed == SEEDS[0]:
                    m, present = fit("xgb", seed, Xtr, tx.permute_window_labels(ytr, S[sc].jan[itr]))
                    ite = S[sc].rows(view, "test", None, seed)
                    s = scores(Y[sc][ite], predict(m, present, S[sc].X(ite)), S[sc].jan[ite], classes, 0)
                    res["controle_A_perm_D1"] = dict(macro=s["macro"], esperado="perto do acaso (~0,12)")
                    del m
                del Xtr
                gc.collect()
        del S, Y
        gc.collect()
    if mode == "diag":
        res["resumo"] = dict(regras_ok=all(v == "ok" for r in res["regras"].values() for k, v in r.items()
                                           if k != "detalhes"))
        return res
    av = pd.DataFrame(res["avaliacoes"])
    cel = av.groupby("celula", sort=False)
    camp_of = av.drop_duplicates("celula").set_index("celula").campanha
    per_cell = cel.macro.mean()
    per_camp = per_cell.groupby(camp_of).mean()
    res["resumo"] = dict(
        score=float(per_camp.mean()),
        score_por_campanha=per_camp.round(4).to_dict(),
        macro_por_celula=per_cell.round(4).to_dict(),
        desvio_entre_execucoes=cel.macro.std(ddof=0).round(4).to_dict(),
        f1_classe_por_celula={c: pd.DataFrame(list(g.f1_classe)).mean().round(3).to_dict() for c, g in cel},
        n_teste_por_celula={c: g.n_teste.iloc[0] for c, g in cel},
        regras_ok=all(v == "ok" for r in res["regras"].values() for k, v in r.items() if k != "detalhes"))
    return res


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("idea", type=Path)
    ap.add_argument("--mode", choices=list(MODE), default="subset")
    ap.add_argument("--proto", nargs="+", default=["xrce", "zenoh"])
    ap.add_argument("--name")
    ap.add_argument("--out-dir", type=Path)
    a = ap.parse_args()
    h = hashlib.sha256(a.idea.read_bytes()).hexdigest()[:16]
    mod = load_idea(a.idea)
    name = a.name or a.idea.stem
    out_dir = a.out_dir or HERE / "runs" / name
    out_dir.mkdir(parents=True, exist_ok=True)
    for proto in a.proto:
        t = time.time()
        res = run(mod, proto, a.mode)
        rec = dict(ideia=name, hash=h, modo=a.mode, proto=proto, quando=time.strftime("%Y-%m-%d %H:%M:%S"),
                   segundos=round(time.time() - t), resultado=res)
        (out_dir / f"{a.mode}-{proto}.json").write_text(json.dumps(rec, ensure_ascii=False, indent=1))
        log(f"{name} {a.mode} {proto}: " + (f"score {res['resumo']['score']:.4f}  {res['resumo']['macro_por_celula']}"
                                              if a.mode != "diag" else "diagnóstico gravado"))


if __name__ == "__main__":
    main()
