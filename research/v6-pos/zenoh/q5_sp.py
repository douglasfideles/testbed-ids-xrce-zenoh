# Pergunta 5: XGBoost do D1-v6 com a porta de origem (A+SP) e com só o indicador "porta de origem = 7447" (A+o7447),
# 5 sementes, teste D1-r2 inteiro. Quais MitM passam a ser acertados e o que a porta deles tem.
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, pandas as pd
import ztr as Z
from ztr import T
from xgboost import XGBClassifier
from sklearn.utils.class_weight import compute_sample_weight
from sklearn.metrics import f1_score

tr_df, tr_meta = Z.load("D1-v6"); te_df, te_meta = Z.load("D1-r2")
classes = sorted(tr_df.Attack_Type.unique()); idx = {c: i for i, c in enumerate(classes)}; iM = idx["MitM"]
trm = tr_df.split.to_numpy() == "train"
ytr = tr_df.Attack_Type.map(idx).to_numpy(np.int32)[trm]; yte = te_df.Attack_Type.map(idx).to_numpy(np.int32)
sw = compute_sample_weight("balanced", ytr).astype(np.float32)
def mat(df, fs):
    X = df[Z.COLS].to_numpy(np.float32)
    if fs == "A+SP": X = np.column_stack([X, df.src_port.to_numpy(np.float32)])
    if fs == "A+o7447": X = np.column_stack([X, (df.src_port.to_numpy() == 7447).astype(np.float32)])
    return X
ctl = {}
for s in Z.SEEDS:
    c = pd.read_csv(f"/root/analise/v6-abertura/pos/controles-zenoh-dos1/seed-{s}/metricas.csv")
    ctl[s] = c[(c.conjunto == "A+SP") & (c.modelo == "XGBoost") & (c.treino == "D1-v6") & (c.teste == "D1-r2")].set_index("classe").f1
rows = []; detail = {}
mitm_te = np.flatnonzero(yte == iM)
for fs in ["A+SP", "A+o7447"]:
    Xtr = mat(tr_df, fs)[trm]; Xte = mat(te_df, fs)
    for s in (Z.SEEDS if fs == "A+SP" else Z.SEEDS[:2]):
        P = dict(T.XGB_PARAMS); P["random_state"] = s; P["n_jobs"] = 3
        m = XGBClassifier(num_class=len(classes), **P); m.fit(Xtr, ytr, sample_weight=sw)
        p = np.argmax(m.predict_proba(Xte), axis=1)
        f1c = f1_score(yte, p, labels=list(range(len(classes))), average=None, zero_division=0)
        r = dict(conjunto=fs, semente=s, macro=float(f1c.mean()), **{c: float(f1c[i]) for i, c in enumerate(classes)},
                 mitm_tp=int(((p == iM) & (yte == iM)).sum()), pred_mitm=int((p == iM).sum()),
                 pred_mitm_por_classe=str(pd.Series(np.array(classes)[yte[p == iM]]).value_counts().to_dict()),
                 imp_extra=float(m.feature_importances_[-1]), rank_extra=int((m.feature_importances_ > m.feature_importances_[-1]).sum()) + 1)
        if fs == "A+SP":
            r["dif_contra_controle"] = float(abs(ctl[s]["macro"] - f1c.mean()))
        rows.append(r)
        tp = np.flatnonzero((p == iM) & (yte == iM)); fp = np.flatnonzero((p == iM) & (yte != iM))
        detail[f"{fs}|{s}"] = dict(
            tp=[dict(src=f"{te_meta.src_ip[i]}:{te_meta.src_port[i]}", dst=f"{te_meta.dst_ip[i]}:{te_meta.dst_port[i]}",
                     pk=float(te_df.bidirectional_packets.iloc[i]), dur_ms=float(te_df.bidirectional_duration_ms.iloc[i])) for i in tp],
            fp=[dict(cls=classes[yte[i]], src=f"{te_meta.src_ip[i]}:{te_meta.src_port[i]}", dst=f"{te_meta.dst_ip[i]}:{te_meta.dst_port[i]}") for i in fp[:60]],
            mitm_pred=str(pd.Series(np.array(classes)[p[mitm_te]]).value_counts().to_dict()))
        Z.log(fs, s, f"macro {f1c.mean():.4f} MitM {f1c[iM]:.4f} tp {r['mitm_tp']} pred_mitm {r['pred_mitm']}", r.get("dif_contra_controle"))
# referência: o modelo A (das previsões orig) nos MitM
for s in Z.SEEDS:
    z = np.load(f"{Z.OUT}/preds/orig-seed-{s}.npz") if os.path.exists(f"{Z.OUT}/preds/orig-seed-{s}.npz") else None
    if z is not None and "pred|XGBoost|D1-v6->D1-r2" in z.files:
        p = z["pred|XGBoost|D1-v6->D1-r2"].astype(int)
        tp = np.flatnonzero((p == iM) & (yte == iM))
        detail[f"A|{s}"] = dict(tp=[f"{te_meta.src_ip[i]}:{te_meta.src_port[i]}->{te_meta.dst_ip[i]}:{te_meta.dst_port[i]}" for i in tp],
                                pred_mitm=int((p == iM).sum()), mitm_pred=str(pd.Series(np.array(classes)[p[mitm_te]]).value_counts().to_dict()))
pd.DataFrame(rows).to_csv(f"{Z.OUT}/q5_sp.csv", index=False)
json.dump(detail, open(f"{Z.OUT}/q5_sp_detalhe.json", "w"), indent=1)
Z.log("Q5SP_FIM")
