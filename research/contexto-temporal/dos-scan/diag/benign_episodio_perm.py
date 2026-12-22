#!/usr/bin/env python3
"""Controles de validade do contexto temporal para DoS-Heavy, DoS-Light e Scan no XRCE-DDS (campanha clássica).

Item ds_ctrl_benign_episodio_permutacao. Para um módulo de features (b0/b1/b3 ou uma ideia ds_*), nos cenários de
desenvolvimento D1 e D2-wifi (células D1->D1, D1->D2-wifi, D2-wifi->D1, D2-wifi->D2-wifi):

  (i)   Benign que TERMINA dentro de um episódio de ataque do trio (intervalo [min t_start, max t_end] da janela do
        harness, com folga de 2 s e de 60 s) x Benign fora de qualquer episódio de ataque (folga de 60 s):
        recall, para onde vão os erros, separado pelo Benign que vai ao (ou vem do) destino do ataque. F1 do Benign
        restrito aos fluxos que terminam dentro do intervalo. Nas células cruzadas também sobre TODO o Benign do
        cenário-alvo (o modelo nunca viu nenhum fluxo dele).
  (ii)  100 permutações dos rótulos SÓ entre as 18 janelas de treino de DoS-Heavy, DoS-Light e Scan (outras classes
        intactas); macro-F1 do trio no teste; p = (1 + #{perm >= obs}) / (N + 1).
  (iii) 20 permutações, entre janelas de treino da MESMA classe, do bloco de features de contexto (cada janela recebe
        as features de outra janela da mesma classe, reamostradas no tamanho certo); compara com o desvio entre
        sementes do modelo sem permutação.
  (iv)  leave-one-episode-out no trio: cada uma das 18 janelas de treino do trio é retirada e testada com um modelo
        treinado no resto do treino; as 9 de teste usam o modelo de referência. Recall por episódio. Mais o recall
        por episódio nos 27 episódios do OUTRO cenário (transferência).
  (v)   contaminação: fração dos fluxos do trio cuja janela de 2 s / 60 s por src_ip (e, informativo, por dst_ip)
        contém fluxos de OUTRA classe; e quanto as features mudam quando a tabela é cortada no início do episódio.

Treino como o modo subset do harness (até 2.000 fluxos por janela, XGBoost do transfer_xai); referência com as 3
sementes do harness e teste inteiro; permutações com teste limitado a 2.000 fluxos por janela.

Uso (na VM, dentro do docker d2/xai, cwd /root/ctx/research/contexto-temporal):
    python3 /root/ctx/research/contexto-temporal/dos-scan-diag/benign_episodio_perm.py <modulo.py> --out <json>
        [--n-perm 100] [--n-ctx 20]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

CT = Path("/root/ctx/research/contexto-temporal")
sys.path.insert(0, str(CT))
import harness as H  # noqa: E402
from ctxlib import window_agg  # noqa: E402

tx = H.tx
PROTO = "xrce"
SCENS = ["D1", "D2-wifi"]
TRIO = ["DoS-Heavy", "DoS-Light", "Scan"]
SEEDS = H.SEEDS
CAP_TR = 2000
CAP_TE = 2000
PADS = (2_000, 60_000)


def log(*a):
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)


class Scen(H.Scen):
    """Igual ao Scen do harness, mas guarda as chaves (tempo, IPs) para os diagnósticos."""

    def __init__(self, mod, scen: str):
        self.name, self.proto = scen, PROTO
        df = H.load(scen, PROTO)
        f, self.sec = H.compute(mod, df, PROTO)
        self.rules = None
        self.df = df
        self.base = df[tx.base_features(PROTO)].to_numpy(np.float32) if getattr(mod, "USE_BASE", True) else None
        self.label = df["Attack_Type"].astype(str).to_numpy()
        self.jan = df["janela"].astype(str).to_numpy()
        self.split = df["split"].to_numpy()
        self.rede = df["rede"].to_numpy()
        self.jidx = pd.Series(self.jan).str.extract(r"(\d+)$")[0].astype(int).to_numpy()
        self.fv, self.cols = f.to_numpy(np.float32), list(f.columns)
        self.t_start = df["t_start"].to_numpy(np.int64)
        self.t_end = df["t_end"].to_numpy(np.int64)
        self.src = df["src_ip"].to_numpy()
        self.dst = df["dst_ip"].to_numpy()
        # episódios = janelas do harness (ataques: lacuna > 60 s abre janela nova)
        g = pd.DataFrame({"jan": self.jan, "cls": self.label, "a": self.t_start, "b": self.t_end,
                          "dst": self.dst, "rede": self.rede, "split": self.split})
        att = g[g.cls != "Benign"]
        ep = att.groupby("jan").agg(cls=("cls", "first"), a=("a", "min"), b=("b", "max"), rede=("rede", "first"),
                                    split=("split", "first"), n=("a", "size"))
        ep["dst"] = att.groupby("jan").dst.agg(lambda s: s.value_counts().index[0])
        self.ep = ep
        self.rows_of = pd.Series(np.arange(len(df))).groupby(self.jan).apply(lambda s: s.to_numpy()).to_dict()
        log(f"{scen}: {len(df)} fluxos, {len(self.cols)} features novas em {self.sec:.0f} s; "
            f"{len(ep)} episódios de ataque, {int(ep.cls.isin(TRIO).sum())} do trio")


def f1_per_class(y, p, n):
    from sklearn.metrics import f1_score
    return f1_score(y, p, labels=list(range(n)), average=None, zero_division=0)


def trio_macro(y, p, n, trio_codes):
    f = f1_per_class(y, p, n)
    return float(np.mean([f[c] for c in trio_codes]))


def inside(t, rede, ep: pd.DataFrame, pad: int):
    """Máscara: o fluxo termina dentro de [a - pad, b + pad] de algum episódio (mesma rede); e o índice do episódio."""
    m = np.zeros(len(t), dtype=bool)
    which = np.full(len(t), -1, dtype=np.int64)
    for k, (a, b, r) in enumerate(zip(ep.a.to_numpy(), ep.b.to_numpy(), ep.rede.to_numpy())):
        hit = (t >= a - pad) & (t <= b + pad) & (rede == r)
        which[hit & ~m] = k
        m |= hit
    return m, which


def benign_block(S_te: Scen, pred: np.ndarray, rows: np.ndarray, classes, ben_code) -> dict:
    """Recall do Benign dentro dos episódios do trio (folgas 2 s, 60 s) e fora de qualquer episódio de ataque."""
    out = {}
    trio_ep = S_te.ep[S_te.ep.cls.isin(TRIO)]
    t, rede = S_te.t_end[rows], S_te.rede[rows]
    y_ben = S_te.label[rows] == "Benign"
    p_ben = pred[rows] == ben_code
    far = np.zeros(len(rows), dtype=bool)
    far[y_ben] = inside(t[y_ben], rede[y_ben], S_te.ep, 60_000)[0]
    cats = {}
    for pad in PADS:
        m, which = inside(t, rede, trio_ep, pad)
        epdst = np.where(which >= 0, trio_ep.dst.to_numpy()[np.maximum(which, 0)], -1)
        same = (S_te.dst[rows] == epdst) | (S_te.src[rows] == epdst)
        cats[f"dentro_trio_{pad // 1000}s"] = m
        cats[f"dentro_trio_{pad // 1000}s_mesmo_destino"] = m & same
        cats[f"dentro_trio_{pad // 1000}s_outro_destino"] = m & ~same
        # F1 do Benign entre TODOS os fluxos (de qualquer classe) que terminam no intervalo
        tp = int((m & y_ben & p_ben).sum())
        fn = int((m & y_ben & ~p_ben).sum())
        fp = int((m & ~y_ben & p_ben).sum())
        out[f"f1_benign_dentro_trio_{pad // 1000}s"] = dict(
            f1=round(2 * tp / max(2 * tp + fp + fn, 1), 4), tp=tp, fn=fn, fp=fp)
    cats["fora_de_ataque_60s"] = ~far
    for k, m in cats.items():
        mb = m & y_ben
        n = int(mb.sum())
        err = pred[rows][mb & ~p_ben]
        dest = {classes[c]: int(v) for c, v in zip(*np.unique(err, return_counts=True))}
        out[k] = dict(n=n, recall=(round(float(p_ben[mb].mean()), 4) if n else None), erros_para=dest)
    return out


def ctx_permute(S: Scen, itr: np.ndarray, rng) -> np.ndarray:
    """Matriz de treino em que cada janela recebe o bloco de contexto de OUTRA janela da mesma classe."""
    X = S.X(itr).copy()
    k0 = X.shape[1] - S.fv.shape[1]
    ctx = S.fv[itr]
    jan, lab = S.jan[itr], S.label[itr]
    for c in np.unique(lab):
        ws = np.unique(jan[lab == c])
        if len(ws) < 2:
            continue
        order = rng.permutation(len(ws))                    # ciclo aleatório: nenhuma janela fica com a própria
        src_of = dict(zip(ws[order], ws[np.roll(order, 1)]))
        for w in ws:
            dst_rows = np.flatnonzero(jan == w)
            src_rows = np.flatnonzero(jan == src_of[w])
            pick = rng.choice(src_rows, size=len(dst_rows), replace=len(src_rows) < len(dst_rows))
            X[dst_rows, k0:] = ctx[pick]
    return X


def contamination(S: Scen) -> dict:
    df = S.df
    lab = S.label
    classes = sorted(np.unique(lab))
    vals = {c: (lab == c).astype(np.float64) for c in classes}
    out = {}
    trio_m = np.isin(lab, TRIO)
    for key in (["src_ip"], ["dst_ip"]):
        for w in PADS:
            a = window_agg(df, key, w, vals)
            n = a.iloc[:, 0].to_numpy()
            cnt = {c: a[f"media_{c}_{'_'.join(key)}_{w // 1000}s"].to_numpy() * n for c in classes}
            res = {}
            for c in TRIO:
                m = lab == c
                other_att = sum(cnt[o][m] for o in classes if o not in (c, "Benign"))
                other_trio = sum(cnt[o][m] for o in TRIO if o != c)
                ben = cnt["Benign"][m]
                res[c] = dict(n=int(m.sum()),
                              frac_com_outro_ataque=round(float((other_att > 0.5).mean()), 5),
                              frac_com_outro_do_trio=round(float((other_trio > 0.5).mean()), 5),
                              frac_com_benign=round(float((ben > 0.5).mean()), 5),
                              parcela_media_de_outras_classes=round(float(((n[m] - cnt[c][m]) / np.maximum(n[m], 1))
                                                                         .mean()), 5))
            out[f"{'_'.join(key)}_{w // 1000}s"] = res
    del trio_m
    return out


def boundary_cut(mod, S: Scen) -> dict:
    """Recalcula as features só com fluxos que terminam a partir do início do episódio e compara no episódio."""
    if not S.cols:
        return {}
    per_cls = {c: [] for c in TRIO}
    col_rel = {c: np.zeros(len(S.cols)) for c in TRIO}
    for jan, e in S.ep[S.ep.cls.isin(TRIO)].iterrows():
        sub = np.flatnonzero((S.t_end >= e.a) & (S.t_end <= e.b) & (S.rede == e.rede))
        fs, _ = H.compute(mod, S.df.iloc[sub], PROTO)
        mine = np.isin(sub, S.rows_of[jan])
        a = S.fv[sub[mine]].astype(np.float64)
        b = fs.to_numpy(np.float64)[mine]
        nan_a, nan_b = np.isnan(a), np.isnan(b)
        rel = np.abs(a - b) / np.maximum(np.maximum(np.abs(a), np.abs(b)), 1e-9)
        rel[nan_a & nan_b] = 0.0
        rel[nan_a ^ nan_b] = 1.0
        rel[(np.abs(a - b) <= 1e-9) & ~(nan_a | nan_b)] = 0.0
        win = np.array([not c.startswith("vinc_") for c in S.cols])   # vinc_* é acumulado desde o início (b3)
        rw = rel[:, win] if win.any() else np.zeros((len(rel), 1))
        per_cls[e.cls].append(dict(frac_celulas_gt1pct=float((rel > 0.01).mean()),
                                   frac_fluxos_algum_gt1pct=float((rel > 0.01).any(axis=1).mean()),
                                   media_rel=float(rel.mean()),
                                   sem_vinc_frac_celulas_gt1pct=float((rw > 0.01).mean()),
                                   sem_vinc_media_rel=float(rw.mean())))
        col_rel[e.cls] += rel.mean(axis=0)
    out = {}
    for c, lst in per_cls.items():
        if not lst:
            continue
        d = pd.DataFrame(lst)
        col_rel[c] /= len(lst)
        top = np.argsort(-col_rel[c])[:4]
        out[c] = dict(episodios=len(lst), frac_celulas_gt1pct=round(float(d.frac_celulas_gt1pct.mean()), 5),
                      frac_fluxos_algum_gt1pct=round(float(d.frac_fluxos_algum_gt1pct.mean()), 5),
                      media_rel=round(float(d.media_rel.mean()), 5),
                      pior_episodio_media_rel=round(float(d.media_rel.max()), 5),
                      sem_vinc_frac_celulas_gt1pct=round(float(d.sem_vinc_frac_celulas_gt1pct.mean()), 5),
                      sem_vinc_media_rel=round(float(d.sem_vinc_media_rel.mean()), 5),
                      sem_vinc_pior_episodio=round(float(d.sem_vinc_media_rel.max()), 5),
                      colunas_que_mais_mudam={S.cols[j]: round(float(col_rel[c][j]), 4) for j in top})
    return out


def save(res, out: Path):
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".tmp")
    tmp.write_text(json.dumps(res, ensure_ascii=False, indent=1, default=float))
    tmp.replace(out)


def main():
    global SEEDS
    ap = argparse.ArgumentParser()
    ap.add_argument("module", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--n-perm", type=int, default=100)
    ap.add_argument("--n-ctx", type=int, default=20)
    ap.add_argument("--quick", action="store_true", help="teste de fumaça: 1 semente, 1 episódio LOEO por cenário")
    a = ap.parse_args()
    if a.quick:
        SEEDS = SEEDS[:1]
    t0 = time.time()
    mod = H.load_idea(a.module)
    S = {s: Scen(mod, s) for s in SCENS}
    classes = sorted({c for v in S.values() for c in np.unique(v.label)})
    n = len(classes)
    code = {c: i for i, c in enumerate(classes)}
    Y = {s: np.array([code[c] for c in v.label], dtype=np.int32) for s, v in S.items()}
    trio_codes = [code[c] for c in TRIO]
    ben = code["Benign"]
    res = dict(modulo=a.module.stem, n_features_novas=len(S[SCENS[0]].cols), cap_treino=CAP_TR, cap_teste_perm=CAP_TE,
               janelas_por_classe={}, referencia={}, i_benign={}, ii_perm_trio={}, iii_perm_contexto={},
               iv_loeo={}, v_contaminacao={}, v_corte_fronteira={})
    for s, v in S.items():
        tab = pd.DataFrame({"c": v.label, "j": v.jan, "s": v.split}).drop_duplicates("j")
        res["janelas_por_classe"][s] = {c: dict(treino=int(((tab.c == c) & (tab.s == "train")).sum()),
                                                teste=int(((tab.c == c) & (tab.s == "test")).sum())) for c in classes}
    te_cap = {s: S[s].rows("", "test", CAP_TE, SEEDS[0]) for s in SCENS}
    te_all = {s: S[s].rows("", "test", None, 0) for s in SCENS}

    # ---------------- referência (3 sementes) + (i) + episódios de teste para (iv)
    pred0 = {}
    ref_trio_cap = {}
    for tr in SCENS:
        for seed in SEEDS:
            itr = S[tr].rows("", "train", CAP_TR, seed)
            m, present = H.fit("xgb", seed, S[tr].X(itr), Y[tr][itr])
            for te in SCENS:
                cell = f"{tr}->{te}"
                pr = H.predict(m, present, S[te].X(np.arange(len(S[te].label))))
                if seed == SEEDS[0]:
                    pred0[cell] = pr
                yt = Y[te][te_all[te]]
                f = f1_per_class(yt, pr[te_all[te]], n)
                r = res["referencia"].setdefault(cell, dict(f1_por_semente=[], trio_cap_por_semente=[]))
                r["f1_por_semente"].append({c: round(float(f[code[c]]), 4) for c in ["Benign"] + TRIO})
                tc = S[te].rows("", "test", CAP_TE, seed)
                r["trio_cap_por_semente"].append(round(trio_macro(Y[te][tc], pr[tc], n, trio_codes), 4))
                ib = res["i_benign"].setdefault(cell, {})
                ib.setdefault("teste", []).append(benign_block(S[te], pr, te_all[te], classes, ben))
                if tr != te:
                    allrows = np.arange(len(S[te].label))
                    ib.setdefault("alvo_todo", []).append(benign_block(S[te], pr, allrows, classes, ben))
            log(f"referência {tr} semente {seed} ({time.time() - t0:.0f} s)")
            del m
    for cell, r in res["referencia"].items():
        r["f1_media"] = pd.DataFrame(r["f1_por_semente"]).mean().round(4).to_dict()
        r["trio_cap_media"] = round(float(np.mean(r["trio_cap_por_semente"])), 4)
        r["trio_cap_desvio"] = round(float(np.std(r["trio_cap_por_semente"])), 4)
        ref_trio_cap[cell] = r["trio_cap_por_semente"][0]
    # (i) resume: média das sementes
    for cell, ib in res["i_benign"].items():
        for part, lst in list(ib.items()):
            summ = {}
            for k in lst[0]:
                if k.startswith("f1_"):
                    summ[k] = dict(f1=round(float(np.mean([x[k]["f1"] for x in lst])), 4), tp=lst[0][k]["tp"],
                                   fn_por_semente=[x[k]["fn"] for x in lst], fp_por_semente=[x[k]["fp"] for x in lst])
                else:
                    recs = [x[k]["recall"] for x in lst if x[k]["recall"] is not None]
                    agg_err = {}
                    for x in lst:
                        for c, v in x[k]["erros_para"].items():
                            agg_err[c] = agg_err.get(c, 0) + v
                    summ[k] = dict(n=lst[0][k]["n"], recall=(round(float(np.mean(recs)), 4) if recs else None),
                                   recall_min_semente=(round(float(np.min(recs)), 4) if recs else None),
                                   erros_para_soma_3_sementes=agg_err)
            ib[part] = summ

    # ---------------- (v) contaminação e corte na fronteira do episódio
    for s in SCENS:
        res["v_contaminacao"][s] = contamination(S[s])
        res["v_corte_fronteira"][s] = boundary_cut(mod, S[s])
        log(f"(v) {s} ({time.time() - t0:.0f} s)")
    save(res, a.out)

    # ---------------- (iv) recall por episódio
    for tr in SCENS:
        itr = S[tr].rows("", "train", CAP_TR, SEEDS[0])
        jtr = S[tr].jan[itr]
        eps = S[tr].ep[S[tr].ep.cls.isin(TRIO)]
        rec = []
        if a.quick:
            eps = pd.concat([eps[eps.split == "train"].head(1), eps[eps.split == "test"].head(1)])
        for jan, e in eps.iterrows():
            rows = S[tr].rows_of[jan]
            if e.split == "train":
                keep = jtr != jan
                m, present = H.fit("xgb", SEEDS[0], S[tr].X(itr[keep]), Y[tr][itr[keep]])
                pr = H.predict(m, present, S[tr].X(rows))
                how = "loeo"
                del m
            else:
                pr = pred0[f"{tr}->{tr}"][rows]
                how = "teste"
            yv = Y[tr][rows]
            err = {classes[c]: int(v) for c, v in zip(*np.unique(pr[pr != yv], return_counts=True))}
            rec.append(dict(janela=jan, classe=e.cls, como=how, n=int(len(rows)),
                            recall=round(float((pr == yv).mean()), 4), erros_para=err))
        other = [x for x in SCENS if x != tr][0]
        cross = []
        for jan, e in S[other].ep[S[other].ep.cls.isin(TRIO)].iterrows():
            rows = S[other].rows_of[jan]
            pr = pred0[f"{tr}->{other}"][rows]
            yv = Y[other][rows]
            cross.append(dict(janela=jan, classe=e.cls, n=int(len(rows)), recall=round(float((pr == yv).mean()), 4)))

        def summ(lst):
            d = pd.DataFrame(lst)
            return dict(n_episodios=len(d), recall_min=float(d.recall.min()), n_abaixo_0_9=int((d.recall < 0.9).sum()),
                        n_abaixo_0_95=int((d.recall < 0.95).sum()),
                        por_classe={c: dict(min=float(g.recall.min()), mediana=float(g.recall.median()))
                                    for c, g in d.groupby("classe")})
        res["iv_loeo"][tr] = dict(no_proprio=summ(rec), episodios=rec,
                                  transferencia=dict(celula=f"{tr}->{other}", **summ(cross), episodios=cross))
        log(f"(iv) {tr}: min {res['iv_loeo'][tr]['no_proprio']['recall_min']} ({time.time() - t0:.0f} s)")

    save(res, a.out)

    # ---------------- (ii) permutação do rótulo só entre as janelas de treino do trio
    for tr in SCENS:
        itr = S[tr].rows("", "train", CAP_TR, SEEDS[0])
        Xtr, ytr = S[tr].X(itr), Y[tr][itr]
        jtr = S[tr].jan[itr]
        trio_rows = np.isin(ytr, trio_codes)
        uj, inv = np.unique(jtr[trio_rows], return_inverse=True)
        wc = np.empty(len(uj), dtype=np.int32)
        wc[inv] = ytr[trio_rows]
        vals = {te: [] for te in SCENS}
        kept = []
        for k in range(a.n_perm):
            rng = np.random.default_rng(7000 + k)
            pw = rng.permutation(wc)
            kept.append(float((pw == wc).mean()))
            yp = ytr.copy()
            yp[trio_rows] = pw[inv]
            m, present = H.fit("xgb", SEEDS[0], Xtr, yp)
            for te in SCENS:
                tc = te_cap[te]
                vals[te].append(trio_macro(Y[te][tc], H.predict(m, present, S[te].X(tc)), n, trio_codes))
            del m
        for te in SCENS:
            cell = f"{tr}->{te}"
            obs = ref_trio_cap[cell]
            v = np.array(vals[te])
            res["ii_perm_trio"][cell] = dict(janelas_trio_treino=len(uj), n_perm=a.n_perm, obs=obs,
                                             perm_media=round(float(v.mean()), 4), perm_p95=round(float(np.percentile(v, 95)), 4),
                                             perm_max=round(float(v.max()), 4),
                                             p=round((1 + int((v >= obs).sum())) / (len(v) + 1), 4),
                                             fracao_media_janelas_que_mantem_rotulo=round(float(np.mean(kept)), 3))
        log(f"(ii) {tr}: {[(c, r['perm_media'], r['p']) for c, r in res['ii_perm_trio'].items()]} "
            f"({time.time() - t0:.0f} s)")
        del Xtr

    save(res, a.out)

    # ---------------- (iii) permutação do contexto entre janelas da MESMA classe
    if S[SCENS[0]].cols and a.n_ctx:
        for tr in SCENS:
            itr = S[tr].rows("", "train", CAP_TR, SEEDS[0])
            ytr = Y[tr][itr]
            vals = {te: dict(trio=[], benign=[], macro=[]) for te in SCENS}
            for k in range(a.n_ctx):
                rng = np.random.default_rng(9000 + k)
                m, present = H.fit("xgb", SEEDS[0], ctx_permute(S[tr], itr, rng), ytr)
                for te in SCENS:
                    tc = te_cap[te]
                    yt = Y[te][tc]
                    f = f1_per_class(yt, H.predict(m, present, S[te].X(tc)), n)
                    pres = np.unique(yt)
                    vals[te]["trio"].append(float(np.mean([f[c] for c in trio_codes])))
                    vals[te]["benign"].append(float(f[ben]))
                    vals[te]["macro"].append(float(np.mean(f[pres])))
                del m
            for te in SCENS:
                cell = f"{tr}->{te}"
                ref = res["referencia"][cell]
                v = vals[te]
                res["iii_perm_contexto"][cell] = dict(
                    n_perm=a.n_ctx, trio_obs_semente0=ref_trio_cap[cell], trio_ref_media_3_sementes=ref["trio_cap_media"],
                    trio_ref_desvio_sementes=ref["trio_cap_desvio"], trio_perm_media=round(float(np.mean(v["trio"])), 4),
                    trio_perm_min=round(float(np.min(v["trio"])), 4),
                    variacao_trio=round(float(np.mean(v["trio"]) - ref_trio_cap[cell]), 4),
                    benign_perm_media=round(float(np.mean(v["benign"])), 4),
                    macro_perm_media=round(float(np.mean(v["macro"])), 4))
            log(f"(iii) {tr} ({time.time() - t0:.0f} s)")

    res["segundos"] = round(time.time() - t0)
    save(res, a.out)
    log(f"gravado {a.out} em {res['segundos']} s")


if __name__ == "__main__":
    main()
