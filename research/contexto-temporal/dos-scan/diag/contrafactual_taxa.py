#!/usr/bin/env python3
"""Contrafactual de taxa (controle de validade ds_ctrl_contrafactual_taxa), XRCE-DDS, campanha clássica.

Pergunta: o modelo separa DoS-Heavy, DoS-Light e Scan pela TAXA do episódio, ou pela identidade do episódio
(atalho do cronograma), pelo volume ou por outra pista? Intervenção: em cada episódio de TESTE (janela) dessas três
classes, dilata-se o tempo dos fluxos do episódio, t' = t0 + α (t - t0), aplicado a t_start e t_end (t0 = início
do episódio), e as features de contexto são recalculadas causalmente sobre a tabela modificada. As features por
fluxo (33) não mudam: o fluxo é o mesmo datagrama; só a taxa muda.

Mundo contrafactual de cada episódio (o passado fica intacto; só o futuro muda):
  passado    todos os fluxos originais da rede com t_end < t0 nos últimos L_MS (qualquer classe), mais os M_TAIL
             últimos fluxos mais antigos de cada chave (origem, destino, par, serviço) que aparece no episódio
             (para features que olham os últimos k fluxos de uma chave); o vínculo IP-MAC (binding_stats) usa o
             histórico INTEIRO da rede antes de t0, por contagens (sobrescrito em `vinc_*`);
  futuro     só o Benign original da mesma rede (fundo), repetido em ciclo se o horizonte passar do fim da rede,
             e o episódio dilatado; os outros ataques do futuro saem (não se mistura outro episódio).
Cada episódio vira uma rede própria na tabela do lote (o contexto não atravessa redes), então todos os
episódios de um (cenário, α, variante) são calculados de uma vez.

Variante `spoof`: cada fluxo do episódio recebe um src_ip novo e único (inundação com origem falsificada).

Modelos: XGBoost (tx.XGB_PARAMS, semente 20261123) treinado no split de treino de D1 e de D2-wifi com no máximo
5.000 fluxos por janela (mesma amostragem do harness, modo ablate). Para cada episódio de teste de um cenário,
predizem os dois modelos: D1->D2-wifi e D2-wifi->D2-wifi nos episódios do D2-wifi; D2-wifi->D1 e D1->D1 nos do D1.

Saída (pequena): JSON com P(pred | classe original, α) por modelo, célula e variante, sobre todos os fluxos
avaliados e sobre os fluxos em regime (offset dilatado >= 60 s), a concordância com a predição sem intervenção
em α = 1, os limiares de troca Heavy<->Light e as taxas nominais por episódio.

Uso (na Linode, dentro do docker do remote.py, -w /root/ctx/research/contexto-temporal):
  python3 dos-scan-diag/ctrl_taxa/contrafactual_taxa.py --modulos <arquivos .py> --variantes normal spoof --out <json>
"""
from __future__ import annotations

import argparse
import gc
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
CT = next(p for p in HERE.parents if (p / "harness.py").exists())   # .../research/contexto-temporal
sys.path.insert(0, str(CT))
sys.path.insert(0, str(CT.parents[1] / "processing"))
import harness as H  # noqa: E402
import transfer_xai as tx  # noqa: E402

PROTO = "xrce"
SEED = 20261123
CAP_TR = 5000
EP_CLASSES = ["DoS-Heavy", "DoS-Light", "Scan"]
ALPHAS = [1 / 4000, 1 / 1000, 1 / 100, 1 / 3.7, 1 / 3, 1 / 2.5, 1 / 2, 1 / 1.5, 1 / 1.25, 1.0,
          1.25, 1.5, 2.0, 2.5, 3.0, 3.7, 10.0, 100.0, 1000.0, 4000.0]
ALPHAS_SPOOF = [1 / 3.7, 1.0, 3.7, 1000.0, 4000.0]
L_MS = 120_000          # passado completo recente (cobre janelas de até 60 s com folga)
M_TAIL = 256            # últimos fluxos mais antigos por chave do episódio (cadência dos últimos k)
H_MS = 7_200_000        # horizonte dilatado avaliado (2 h)
REGIME_MS = 60_000      # fluxos com offset dilatado >= 60 s: janelas de 60 s já cheias de episódio
SAMPLE = 5000           # fluxos avaliados por episódio (amostra uniforme, semente fixa)
VINC = [("src_ip", "src_mac"), ("dst_ip", "dst_mac")]


def log(*a) -> None:
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)


def akey(a: float) -> str:
    return f"1/{1 / a:g}" if a < 1 else f"{a:g}"


def train_rows(split: np.ndarray, jan: np.ndarray, cap: int, seed: int) -> np.ndarray:
    """Igual a harness.Scen.rows('', 'train', cap, seed)."""
    idx = np.flatnonzero(split == "train")
    order = np.random.default_rng(seed).permutation(len(idx))
    s = pd.Series(jan[idx][order])
    return np.sort(idx[order[(s.groupby(s).cumcount() < cap).to_numpy()]])


def sample_idx(n: int, e: int) -> np.ndarray:
    if n <= SAMPLE:
        return np.arange(n)
    return np.sort(np.random.default_rng(1000 + e).choice(n, size=SAMPLE, replace=False))


class Episodes:
    """Episódios de teste de um cenário e as partes fixas (passado, fundo, histórico do vínculo) de cada um."""

    def __init__(self, df: pd.DataFrame, scen: str):
        self.scen = scen
        lab = df["Attack_Type"].astype(str).to_numpy()
        jan = df["janela"].astype(str).to_numpy()
        split = df["split"].to_numpy()
        t_end = df["t_end"].to_numpy()
        t_start = df["t_start"].to_numpy()
        rede = df["rede"].to_numpy()
        m = (split == "test") & np.isin(lab, EP_CLASSES)
        self.eps = []
        for w in sorted(set(jan[m])):
            idx = np.flatnonzero(m & (jan == w))
            idx = idx[np.lexsort((idx, t_end[idx]))]
            r = int(rede[idx[0]])
            assert (rede[idx] == r).all()
            t0 = int(t_start[idx].min())
            span_s = max((t_end[idx].max() - t0) / 1000.0, 1e-3)
            self.eps.append(dict(janela=w, classe=lab[idx[0]], rede=r, idx=idx, t0=t0, n=len(idx),
                                 taxa=len(idx) / span_s, span_s=span_s))
        log(f"{scen}: {len(self.eps)} episódios de teste "
            + str({c: sum(e['classe'] == c for e in self.eps) for c in EP_CLASSES}))
        by_rede = {r: np.flatnonzero(rede == r) for r in np.unique(rede)}
        for e in self.eps:
            r_idx = by_rede[e["rede"]]
            te = t_end[r_idx]
            t0 = e["t0"]
            look = r_idx[(te < t0) & (te >= t0 - L_MS)]
            old = r_idx[te < t0 - L_MS]
            ep_df = df.iloc[e["idx"]]
            tails = []
            if len(old):
                od = df.iloc[old][["src_ip", "dst_ip", "dst_port"]]
                for cols in (["src_ip"], ["dst_ip"], ["src_ip", "dst_ip"], ["dst_ip", "dst_port"],
                             ["src_ip", "dst_ip", "dst_port"]):
                    keys = pd.MultiIndex.from_frame(ep_df[cols].drop_duplicates()) if len(cols) > 1 else \
                        pd.Index(ep_df[cols[0]].unique())
                    ok = (pd.MultiIndex.from_frame(od[cols]) if len(cols) > 1 else pd.Index(od[cols[0]])).isin(keys)
                    sub = od[ok]
                    sub = sub.assign(_t=t_end[sub.index.to_numpy()]).sort_values("_t", kind="stable")
                    tails.append(sub.groupby(cols, sort=False).tail(M_TAIL).index.to_numpy())
            past = np.unique(np.concatenate([look] + tails)) if tails else look
            # fundo futuro: Benign da mesma rede a partir de t0, em ciclo se passar do fim da rede
            ben = r_idx[lab[r_idx] == "Benign"]
            r_min, r_max = int(t_start[r_idx].min()), int(t_end[r_idx].max())
            period = r_max - r_min + 1000
            fut, shift = [], []
            b0 = ben[t_end[ben] >= t0]
            fut.append(b0[t_end[b0] <= t0 + H_MS])
            shift.append(np.zeros(len(fut[-1]), dtype=np.int64))
            k, cover = 1, r_max
            while cover < t0 + H_MS:
                tt = t_end[ben] + k * period
                sel = ben[(tt > cover) & (tt <= t0 + H_MS)]
                fut.append(sel)
                shift.append(np.full(len(sel), k * period, dtype=np.int64))
                cover += period
                k += 1
            e["past"] = past
            e["fut"] = np.concatenate(fut)
            e["fut_shift"] = np.concatenate(shift)
            # histórico do vínculo IP-MAC: TODO o passado da rede (t_end < t0)
            pdf = df.iloc[r_idx[te < t0]]
            pdf = pdf.assign(_t=t_end[pdf.index.to_numpy()]).sort_values("_t", kind="stable")
            hist = {}
            for ipc, macc in VINC:
                g = pdf.groupby(ipc, sort=False)
                hist[(ipc, macc)] = dict(
                    n_ip=g.size().to_dict(),
                    k_pair=pdf.groupby([ipc, macc], sort=False).size().to_dict(),
                    dist=g[macc].nunique().to_dict(),
                    first=g[macc].first().to_dict())
            e["hist"] = hist
            del pdf
        self.max_ip = int(max(df["src_ip"].max(), df["dst_ip"].max()))


def binding_future(loc: pd.DataFrame, fut_mask: np.ndarray, ep_of: np.ndarray, eps, ipc: str, macc: str) -> dict:
    """Vínculo IP-MAC (mesma definição do ctxlib.binding_stats) nas linhas futuras do lote, continuando o histórico
    completo de cada episódio. Linhas passadas recebem NaN (não são avaliadas)."""
    n = len(loc)
    out = {s: np.full(n, np.nan) for s in ("macs_distintos", "difere_do_primeiro", "fracao_deste_mac")}
    fi = np.flatnonzero(fut_mask)
    d = pd.DataFrame({"ep": ep_of[fi], "ip": loc[ipc].to_numpy()[fi], "mac": loc[macc].to_numpy()[fi],
                      "t": loc["t_end"].to_numpy()[fi], "pos": fi})
    d = d.sort_values(["t", "pos"], kind="stable")
    n_loc = d.groupby(["ep", "ip"], sort=False).cumcount().to_numpy() + 1
    k_loc = d.groupby(["ep", "ip", "mac"], sort=False).cumcount().to_numpy()
    hn = np.zeros(len(d))
    hk = np.zeros(len(d))
    hd = np.zeros(len(d))
    hf = np.full(len(d), -1, dtype=np.int64)
    epv, ipv, macv = d.ep.to_numpy(), d.ip.to_numpy(), d.mac.to_numpy()
    for e_id in np.unique(epv):
        m = epv == e_id
        h = eps[e_id]["hist"][(ipc, macc)]
        ips, macs = ipv[m], macv[m]
        hn[m] = pd.Series(ips).map(h["n_ip"]).fillna(0).to_numpy()
        hd[m] = pd.Series(ips).map(h["dist"]).fillna(0).to_numpy()
        hf[m] = pd.Series(ips).map(h["first"]).fillna(-1).to_numpy().astype(np.int64)
        hk[m] = np.array([h["k_pair"].get((a, b), 0) for a, b in zip(ips.tolist(), macs.tolist())]) \
            if m.sum() < 200_000 else pd.Series(list(zip(ips.tolist(), macs.tolist()))).map(h["k_pair"]).fillna(0).to_numpy()
    k_pair = hk + k_loc
    n_ip = hn + n_loc
    novo = (k_pair == 0).astype(np.int64)
    dist = hd + pd.Series(novo).groupby([epv, ipv]).cumsum().to_numpy()
    first_loc = d.groupby(["ep", "ip"], sort=False)["mac"].transform("first").to_numpy()
    primeiro = np.where(hf >= 0, hf, first_loc)
    pos = d.pos.to_numpy()
    out["macs_distintos"][pos] = dist
    out["difere_do_primeiro"][pos] = (macv != primeiro).astype(np.float64)
    out["fracao_deste_mac"][pos] = (k_pair + 1) / n_ip
    return out


def build_batch(df: pd.DataFrame, E: Episodes, alpha: float, variant: str):
    """Tabela do lote: cada episódio numa rede própria = passado + fundo Benign + episódio dilatado."""
    cols = tx.base_features(PROTO) + H.KEYS
    parts, meta = [], []
    for e_id, e in enumerate(E.eps):
        t0 = e["t0"]
        ep = df.iloc[e["idx"]][cols].copy()
        ts = ep["t_start"].to_numpy().astype(np.float64)
        tend = ep["t_end"].to_numpy().astype(np.float64)
        ep["t_start"] = (t0 + np.round(alpha * (ts - t0))).astype(np.int64)
        ep["t_end"] = (t0 + np.round(alpha * (tend - t0))).astype(np.int64)
        off = ep["t_end"].to_numpy() - t0
        keep = off <= H_MS
        ep = ep[keep]
        off = off[keep]
        orig_pos = e["idx"][keep]
        if variant == "spoof":
            base = E.max_ip + 1 + 10_000_000 * (e_id + 1)
            ep["src_ip"] = (base + np.arange(len(ep))).astype(np.int64)
        pa = df.iloc[e["past"]][cols].copy()
        fu = df.iloc[e["fut"]][cols].copy()
        fu["t_start"] = fu["t_start"].to_numpy() + e["fut_shift"]
        fu["t_end"] = fu["t_end"].to_numpy() + e["fut_shift"]
        t_lim = t0 + int(off.max()) + 1 if len(off) else t0
        fmask = fu["t_end"].to_numpy() <= max(t_lim, t0)
        fu = fu[fmask]
        n_pa, n_fu, n_ep = len(pa), len(fu), len(ep)
        blk = pd.concat([pa, fu, ep], ignore_index=True)
        blk["rede"] = np.int32(100_000 + e_id)
        parts.append(blk)
        meta.append(pd.DataFrame({
            "ep": np.full(n_pa + n_fu + n_ep, e_id, dtype=np.int32),
            "kind": np.r_[np.zeros(n_pa, np.int8), np.ones(n_fu, np.int8), np.full(n_ep, 2, np.int8)],
            "off": np.r_[np.full(n_pa + n_fu, -1, np.int64), off],
            "orig": np.r_[e["past"], np.full(n_fu, -1, np.int64), orig_pos],
            "sortpos": np.r_[e["past"], e["fut"][fmask] + 10_000_000_000 * 0, orig_pos].astype(np.int64)}))
    loc = pd.concat(parts, ignore_index=True)
    mt = pd.concat(meta, ignore_index=True)
    order = np.lexsort((mt["sortpos"].to_numpy(), loc["t_end"].to_numpy(), mt["ep"].to_numpy()))
    loc = loc.iloc[order].reset_index(drop=True)
    mt = mt.iloc[order].reset_index(drop=True)
    for c in ("src_ip", "dst_ip"):
        loc[c] = loc[c].astype(np.int64)
    return loc, mt


def features_loc(mod, loc: pd.DataFrame, mt: pd.DataFrame, E: Episodes) -> pd.DataFrame:
    f, _ = H.compute(mod, loc, PROTO)
    fut = (mt["kind"].to_numpy() >= 1)
    ep_of = mt["ep"].to_numpy()
    for ipc, macc in VINC:
        tag = f"vinc_{ipc}_{macc}_"
        if any(c.startswith(tag) for c in f.columns):
            b = binding_future(loc, fut, ep_of, E.eps, ipc, macc)
            for s, v in b.items():
                if tag + s in f.columns:
                    f[tag + s] = v.astype(np.float32)
    return f


def frac(pred: np.ndarray, classes: list) -> dict:
    if len(pred) == 0:
        return {}
    u, c = np.unique(pred, return_counts=True)
    return {classes[i]: round(float(k) / len(pred), 4) for i, k in zip(u, c)}


def crossing(xs, ps, lo_is_high: bool):
    """α (escala log) em que P cruza 0,5. lo_is_high: P começa alto no menor α e cai."""
    xs, ps = np.log(np.asarray(xs)), np.asarray(ps)
    for i in range(len(xs) - 1):
        a, b = ps[i], ps[i + 1]
        if (a - 0.5) * (b - 0.5) <= 0 and a != b:
            return float(np.exp(xs[i] + (0.5 - a) / (b - a) * (xs[i + 1] - xs[i])))
    return None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--modulos", nargs="+", required=True)
    ap.add_argument("--variantes", nargs="+", default=["normal", "spoof"])
    ap.add_argument("--out", required=True)
    ap.add_argument("--alphas", nargs="+", help="ex.: 1 3.7 1/3.7 (padrão: a grade completa)")
    ap.add_argument("--alphas-spoof", nargs="+")
    a = ap.parse_args()
    parse = lambda v: [1 / float(x[2:]) if x.startswith("1/") else float(x) for x in v]  # noqa: E731
    global ALPHAS, ALPHAS_SPOOF
    if a.alphas:
        ALPHAS = parse(a.alphas)
    if a.alphas_spoof:
        ALPHAS_SPOOF = parse(a.alphas_spoof)
    t_all = time.time()
    mods = {Path(p).stem: H.load_idea(Path(p)) for p in a.modulos}
    scens = ["D1", "D2-wifi"]
    dfs = {s: H.load(s, PROTO) for s in scens}
    classes = sorted({c for d in dfs.values() for c in d["Attack_Type"].astype(str).unique()})
    code = {c: i for i, c in enumerate(classes)}
    E = {s: Episodes(dfs[s], s) for s in scens}
    res = dict(config=dict(alphas=[akey(x) for x in ALPHAS], alphas_spoof=[akey(x) for x in ALPHAS_SPOOF],
                           L_MS=L_MS, M_TAIL=M_TAIL, H_MS=H_MS, REGIME_MS=REGIME_MS, SAMPLE=SAMPLE, CAP_TR=CAP_TR,
                           seed=SEED, classes=classes),
               episodios={s: [dict(janela=e["janela"], classe=e["classe"], rede=e["rede"], n=e["n"],
                                   taxa_fluxos_s=round(e["taxa"], 3), duracao_s=round(e["span_s"], 1),
                                   n_passado=int(len(e["past"])), n_fundo=int(len(e["fut"])))
                              for e in E[s].eps] for s in scens},
               modelos={})
    # amostra avaliada em α = 1 (todo o episódio está no horizonte): referência sem intervenção
    S1 = {s: [E[s].eps[i]["idx"][sample_idx(E[s].eps[i]["n"], i)] for i in range(len(E[s].eps))] for s in scens}
    models, ref = {}, {}
    for name, mod in mods.items():
        t = time.time()
        use_base = getattr(mod, "USE_BASE", True)
        for s in scens:
            df = dfs[s]
            f, sec = H.compute(mod, df, PROTO)
            base = df[tx.base_features(PROTO)].to_numpy(np.float32)
            X = (lambda idx: np.hstack(([base[idx]] if use_base else []) + ([f.to_numpy(np.float32)[idx]]
                                                                             if f.shape[1] else [])))
            itr = train_rows(df["split"].to_numpy(), df["janela"].astype(str).to_numpy(), CAP_TR, SEED)
            y = np.array([code[c] for c in df["Attack_Type"].astype(str).to_numpy()[itr]], dtype=np.int32)
            m, present = H.fit("xgb", SEED, X(itr), y)
            models[(name, s)] = (m, present)
            allS1 = np.concatenate(S1[s])
            ref[(name, s)] = dict(X=X(allS1), F=(f.to_numpy(np.float32)[allS1] if f.shape[1] else None),
                                  cols=list(f.columns))
            del f, base
            gc.collect()
        log(f"modelo {name}: treinado em D1 e D2-wifi ({time.time() - t:.0f} s)")
    # predição sem intervenção
    for name in mods:
        res["modelos"][name] = {}
        for s in scens:
            for tr in scens:
                cell = f"{tr}->{s}"
                m, present = models[(name, tr)]
                p = H.predict(m, present, ref[(name, s)]["X"])
                ref[(name, s)].setdefault("pred", {})[tr] = p
                labs = np.concatenate([np.full(len(S1[s][i]), code[E[s].eps[i]["classe"]]) for i in range(len(E[s].eps))])
                res["modelos"][name][cell] = dict(sem_intervencao={c: frac(p[labs == code[c]], classes)
                                                                   for c in EP_CLASSES}, contrafactual={})
    for variant in a.variantes:
        alphas = ALPHAS if variant == "normal" else ALPHAS_SPOOF
        for s in scens:
            df = dfs[s]
            for alpha in alphas:
                t = time.time()
                loc, mt = build_batch(df, E[s], alpha, variant)
                ep_rows = []      # por episódio: linhas do lote avaliadas
                for e_id, e in enumerate(E[s].eps):
                    rows = np.flatnonzero((mt["ep"].to_numpy() == e_id) & (mt["kind"].to_numpy() == 2))
                    rows = rows[np.argsort(mt["orig"].to_numpy()[rows], kind="stable")]
                    if alpha == 1.0:
                        want = S1[s][e_id]
                        rows = rows[np.isin(mt["orig"].to_numpy()[rows], want)]
                    else:
                        rows = rows[sample_idx(len(rows), e_id)]
                    ep_rows.append(rows)
                allr = np.concatenate(ep_rows)
                labs = np.concatenate([np.full(len(r), code[E[s].eps[i]["classe"]]) for i, r in enumerate(ep_rows)])
                offs = mt["off"].to_numpy()[allr]
                base = loc[tx.base_features(PROTO)].to_numpy(np.float32)[allr]
                for name, mod in mods.items():
                    f = features_loc(mod, loc, mt, E[s])
                    fv = f.to_numpy(np.float32)[allr] if f.shape[1] else None
                    use_base = getattr(mod, "USE_BASE", True)
                    X = np.hstack(([base] if use_base else []) + ([fv] if fv is not None else []))
                    for tr in scens:
                        cell = f"{tr}->{s}"
                        m, present = models[(name, tr)]
                        p = H.predict(m, present, X)
                        cf = res["modelos"][name][cell]["contrafactual"].setdefault(variant, {})
                        for c in EP_CLASSES:
                            mc = labs == code[c]
                            cf.setdefault(c, {})[akey(alpha)] = dict(
                                n=int(mc.sum()), p=frac(p[mc], classes),
                                n_regime=int((mc & (offs >= REGIME_MS)).sum()),
                                p_regime=frac(p[mc & (offs >= REGIME_MS)], classes),
                                por_episodio=[frac(p[(labs == code[c]) & np.isin(allr, r)], classes).get(c, 0.0)
                                              for i, r in enumerate(ep_rows) if E[s].eps[i]["classe"] == c])
                        if alpha == 1.0 and variant == "normal":
                            # concordância com a predição sem intervenção (mesmos fluxos, mesma ordem: orig)
                            o_loc = mt["orig"].to_numpy()[allr]
                            o_ref = np.concatenate(S1[s])
                            pos = pd.Series(np.arange(len(o_ref)), index=o_ref)[o_loc].to_numpy()
                            p_ref = ref[(name, s)]["pred"][tr][pos]
                            chk = dict(concordancia_pred=round(float((p == p_ref).mean()), 5), n=int(len(p)))
                            if fv is not None:
                                F_ref = ref[(name, s)]["F"][pos]
                                same = np.isclose(fv, F_ref, rtol=1e-4, atol=1e-5) | (np.isnan(fv) & np.isnan(F_ref))
                                chk["frac_linhas_feature_diferente"] = round(float((~same.all(axis=1)).mean()), 5)
                                bad = [f.columns[j] for j in np.flatnonzero(~same.all(axis=0))]
                                chk["colunas_diferentes"] = {c: round(float((~same[:, f.columns.get_loc(c)]).mean()), 5)
                                                             for c in bad[:12]}
                            res["modelos"][name][cell]["checagem_alpha1"] = chk
                    del f, fv, X
                log(f"{s} {variant} α={akey(alpha)}: lote {len(loc)} linhas, {len(allr)} avaliadas "
                    f"({time.time() - t:.0f} s)")
                del loc, mt, base
                gc.collect()
            Path(a.out).write_text(json.dumps(res, ensure_ascii=False, indent=1))
    # limiares e critérios (variante normal)
    for name in mods:
        for cell, r in res["modelos"][name].items():
            spf = r["contrafactual"].get("spoof")
            if spf:
                r["spoof_alpha1_acerto"] = {c: spf[c]["1"]["p"].get(c, 0.0) for c in EP_CLASSES if "1" in spf[c]}
            cf = r["contrafactual"].get("normal")
            if not cf:
                continue
            g = lambda c, al, k: cf[c][akey(al)]["p"].get(k, 0.0) if akey(al) in cf[c] else None  # noqa: E731
            up = [x for x in ALPHAS if 1.0 <= x <= 3.7]
            dn = [x for x in ALPHAS if 1 / 3.7 <= x <= 1.0]
            at_h = crossing(up, [g("DoS-Heavy", x, "DoS-Light") for x in up], lo_is_high=False) if len(up) > 1 else None
            at_l = crossing(dn, [g("DoS-Light", x, "DoS-Heavy") for x in dn], lo_is_high=True) if len(dn) > 1 else None
            r["limiares"] = dict(
                alpha_troca_heavy_para_light=at_h, margem_heavy=(min(at_h, 3.7 / at_h) if at_h else None),
                alpha_troca_light_para_heavy=at_l, margem_light=(min(1 / at_l, 3.7 * at_l) if at_l else None))
            dos = lambda x: (cf["Scan"][akey(x)]["p"].get("DoS-Heavy", 0.0) + cf["Scan"][akey(x)]["p"].get("DoS-Light", 0.0)) if akey(x) in cf["Scan"] else None  # noqa: E731
            r["criterios"] = dict(
                heavy_x3_7_vira_light=g("DoS-Heavy", 3.7, "DoS-Light"),
                light_div3_7_vira_heavy=g("DoS-Light", 1 / 3.7, "DoS-Heavy"),
                heavy_x4000_vira_scan=g("DoS-Heavy", 4000.0, "Scan"), heavy_x1000_vira_scan=g("DoS-Heavy", 1000.0, "Scan"),
                light_x1000_vira_scan=g("DoS-Light", 1000.0, "Scan"), light_x4000_vira_scan=g("DoS-Light", 4000.0, "Scan"),
                scan_div1000_vira_dos=dos(1 / 1000), scan_div4000_vira_dos=dos(1 / 4000),
                alpha1_concordancia=r.get("checagem_alpha1", {}).get("concordancia_pred"))
    res["segundos"] = round(time.time() - t_all)
    Path(a.out).write_text(json.dumps(res, ensure_ascii=False, indent=1))
    log(f"gravado {a.out} ({res['segundos']} s)")


if __name__ == "__main__":
    main()
