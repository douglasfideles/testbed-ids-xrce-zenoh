#!/usr/bin/env python3
"""Conferência de rede da v6 (docs/v6/PLANO-V6.md §3.3, nível dataset). Só estatística de rede, nenhum classificador.

Os critérios NÃO ficam no código: são lidos do bloco ```json criterios-v6``` do PREREG (docs/v6/PREREG.md depois do
congelamento; antes, docs/v6/PREREG-rascunho.md). Se o PREREG disser "congelado": false, ou se faltar a lista de
janelas de calibração, o relatório sai com a faixa "NÃO VALE COMO ACEITE".

Referências (ver o PREREG): contagens comparam com a referência inteira (o cronograma emulado é o do D1 inteiro);
critérios de forma (quantis do SYN→RST, taxa por janela, cauda do DiscoveryFlood, pacotes por janela do NetSecBed)
usam só as janelas de calibração da referência (docs/v6/janelas-calibracao.csv, saída de
`XAI_SPLIT_SEED=20261210 transfer_xai.py janelas`). O RTT de handshake precisa do pcap: entra por --rtt-csv.

Uso (no host de análise; lê os CSVs em blocos, com poucas colunas):
  verify_v6.py --root <raiz com datasets-sem-ruido/> --new D2-wifi-v6 --ref D1-v6 \
      --prereg docs/v6/PREREG.md --cal-windows docs/v6/janelas-calibracao.csv \
      [--rtt-csv rtt.csv] [--perfil D2|D3|NetSecBed] [--protos xrce zenoh] --out docs/v6/QUALIDADE-D2-wifi-v6.md
Saída: 0 = tudo passou e vale como aceite; 2 = algum critério reprovou; 3 = nada reprovou, mas algum ficou sem
avaliar; 4 = tudo passou, mas não vale como aceite (PREREG não congelado ou sem janelas de calibração).
Grava também <out>.json com cada verificação (para o manifesto).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

import numpy as np
import pandas as pd

COLS = ["Attack_Type", "protocol", "src_ip", "dst_ip", "src_port", "dst_port", "bidirectional_first_seen_ms",
        "bidirectional_duration_ms", "bidirectional_packets", "src2dst_packets", "dst2src_packets", "src2dst_min_ps",
        "src2dst_max_ps", "bidirectional_max_ps", "src2dst_min_piat_ms", "dst2src_max_piat_ms",
        "bidirectional_max_piat_ms"]
SLIM = ["Attack_Type", "bidirectional_first_seen_ms", "src2dst_min_piat_ms", "bidirectional_packets",
        "src2dst_packets", "dst2src_packets"]
BIG = {"DoS-Heavy", "DoS-Light", "XRCE-UdpDos"}      # muitos fluxos: só colunas numéricas mínimas
AGG_ONLY = {"Scan"}                                   # milhões de fluxos: só agregados
PASS, FAIL, NA, INFO = "passou", "REPROVOU", "NÃO AVALIADO", "informativo"
LIM = "LIMITE"   # linha que reprova mas é limite registrado no PREREG (bloco "limites"; decisões B2, B3, B4, B8, B11)
TS = "bidirectional_first_seen_ms"


# ---------------------------------------------------------------- utilidades
def fmt(v, d=3):
    if v is None or (isinstance(v, float) and not np.isfinite(v)):
        return "—"
    if isinstance(v, (int, np.integer)):
        return f"{int(v):,}".replace(",", ".")
    return f"{v:.{d}f}".replace(".", ",")


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def read_prereg(p: Path) -> dict:
    txt = p.read_text(encoding="utf-8")
    m = re.search(r"```json criterios-v6\s*\n(.*?)\n```", txt, re.S)
    if not m:
        raise SystemExit(f"{p}: não achei o bloco ```json criterios-v6```")
    return json.loads(m.group(1))


def win_ids(ts: np.ndarray, gap: int) -> np.ndarray:
    """Janela por intervalo: começa uma nova quando o intervalo entre fluxos passa de `gap` ms (= transfer_xai)."""
    if len(ts) == 0:
        return np.zeros(0, dtype=np.int64)
    o = np.argsort(ts, kind="mergesort")
    s = ts[o]
    ids_s = np.r_[0, np.cumsum(np.diff(s) > gap)]
    ids = np.empty(len(ts), dtype=np.int64)
    ids[o] = ids_s
    return ids


def per_window(ts: np.ndarray, gap: int, vals: np.ndarray | None = None) -> pd.DataFrame:
    w = win_ids(ts, gap)
    d = pd.DataFrame({"w": w, "ts": ts, "v": vals if vals is not None else np.ones(len(ts))})
    g = d.groupby("w").agg(n=("ts", "size"), t0=("ts", "min"), t1=("ts", "max"), soma=("v", "sum"))
    g["dur_s"] = np.maximum((g.t1 - g.t0) / 1000.0, 1.0)
    return g


def best_threshold_bal_acc(a: np.ndarray, b: np.ndarray) -> float:
    """Acurácia balanceada do melhor limiar único (= melhor_limiar de docs/problemas-v5/q1q2_distribuicoes.py)."""
    if len(a) == 0 or len(b) == 0:
        return float("nan")
    v = np.concatenate([a, b]).astype(np.float64)
    y = np.concatenate([np.ones(len(a)), np.zeros(len(b))])
    o = np.argsort(v, kind="mergesort")
    v, y = v[o], y[o]
    tpr = np.cumsum(y) / y.sum()
    fpr = np.cumsum(1 - y) / (1 - y).sum()
    last = np.r_[v[1:] != v[:-1], True]
    return float((0.5 * np.abs(tpr - fpr) + 0.5)[last].max())


class CalWindows:
    """Janelas de calibração (split de treino) da referência, por (protocolo, classe)."""

    def __init__(self, path: Path | None, cenario: str, margin: int):
        self.ok, self.iv, self.path, self.familia = False, {}, path, []
        if path is None or not path.exists():
            return
        w = pd.read_csv(path)
        if "split" in w.columns:
            w = w[w.split == "train"]
        w = w[w.cenario.astype(str) == cenario]
        self.familia = sorted(w.familia.astype(str).unique()) if "familia" in w.columns else []
        for (p, c), g in w.groupby(["protocolo", "classe"]):
            a = np.sort(np.c_[g.t_ini_ms.to_numpy(np.int64) - margin, g.t_fim_ms.to_numpy(np.int64) + margin], axis=0)
            self.iv[(p, c)] = a
        self.ok = bool(self.iv)

    def has(self, proto: str) -> bool:
        return any(p == proto for p, _ in self.iv)

    def mask(self, proto: str, cls: str, ts: np.ndarray) -> np.ndarray:
        a = self.iv.get((proto, cls))
        if a is None:
            return np.zeros(len(ts), dtype=bool)
        k = np.searchsorted(a[:, 0], ts, side="right") - 1
        ok = k >= 0
        ok[ok] = ts[ok] <= a[k[ok], 1]
        return ok


# ---------------------------------------------------------------- leitura (em blocos)
class Data:
    def __init__(self, path: Path, proto: str, atk_suffix: str, chunksize: int):
        self.path, self.proto = path, proto
        self.counts: dict[str, int] = {}
        self.pad: dict[str, list] = {}          # dst_ip -> [fluxos com ida, fluxos com menor pacote de ida < 60 B]
        self.scan_udp = {"7447": 0, "7446": 0}
        slim, full = [], []
        hdr = pd.read_csv(path, nrows=0).columns
        use = [c for c in COLS if c in hdr]
        for ch in pd.read_csv(path, usecols=use, chunksize=chunksize, low_memory=False,
                              dtype={"Attack_Type": "category", "src_ip": "category", "dst_ip": "category"}):
            ch["Attack_Type"] = ch["Attack_Type"].astype(str)
            for k, v in ch.Attack_Type.value_counts().items():
                self.counts[k] = self.counts.get(k, 0) + int(v)
            q = ch.loc[ch.src2dst_packets > 0, ["dst_ip", "src2dst_min_ps"]]
            q = pd.DataFrame({"ip": q.dst_ip.astype(str), "lt": (q.src2dst_min_ps < 60).astype(np.int64)})
            g = q.groupby("ip").agg(n=("lt", "size"), lt=("lt", "sum"))
            for ip, n_, lt_ in zip(g.index, g["n"], g["lt"]):
                acc = self.pad.setdefault(ip, [0, 0])
                acc[0] += int(n_)
                acc[1] += int(lt_)
            sc = ch[(ch.Attack_Type == "Scan") & (ch.protocol == 17)]
            self.scan_udp["7447"] += int((sc.dst_port == 7447).sum())
            self.scan_udp["7446"] += int((sc.dst_port == 7446).sum())
            isbig = ch.Attack_Type.isin(BIG)
            slim.append(ch.loc[isbig, SLIM])
            full.append(ch.loc[~isbig & ~ch.Attack_Type.isin(AGG_ONLY)])
        self.slim = pd.concat(slim, ignore_index=True) if slim else pd.DataFrame(columns=SLIM)
        self.full = pd.concat(full, ignore_index=True) if full else pd.DataFrame(columns=use)
        for d in (self.slim, self.full):
            d["Attack_Type"] = d["Attack_Type"].astype(str)
        self.broker = self._broker()

    def _broker(self) -> str:
        """Broker = destino mais comum dos fluxos benignos na porta do serviço (8888 no XRCE, 7447 no Zenoh)."""
        port = 8888 if self.proto == "xrce" else 7447
        b = self.full[(self.full.Attack_Type == "Benign") & ((self.full.dst_port == port) | (self.full.src_port == port))]
        if len(b):
            ip = b.dst_ip.astype(str).where(b.dst_port == port, b.src_ip.astype(str))
            return str(ip.mode().iloc[0])
        return max(self.pad, key=lambda k: self.pad[k][0]) if self.pad else ""

    def cls(self, c: str) -> pd.DataFrame:
        src = self.slim if c in BIG else self.full
        return src[src.Attack_Type == c]


# ---------------------------------------------------------------- verificações
class Report:
    def __init__(self):
        self.checks: list[dict] = []
        self.lines: list[str] = []

    def add(self, proto, nome, status, valor, ref=""):
        self.checks.append(dict(protocolo=proto, verificacao=nome, resultado=status, valor=valor, referencia=ref))

    def ok(self, cond) -> str:
        return PASS if bool(cond) else FAIL


def applies(crit: dict, perfil: str) -> bool:
    return perfil in crit.get("perfis", [])


def ref_subset(ref: Data, cal: CalWindows, proto: str, c: str) -> tuple[pd.DataFrame, bool]:
    d = ref.cls(c)
    if cal.ok and cal.has(proto):
        return d[cal.mask(proto, c, d[TS].to_numpy(np.int64))], True
    return d, False


def check_counts(R, perfil, proto, new, ref, crit):
    k = crit["contagem"]
    exc = k.get("excecoes", {})
    key = f"{perfil}-cabeado" if (perfil == "D3" and crit.get("broker_cabeado") and f"{perfil}-cabeado" in exc) else perfil
    exc = exc.get(key, {}).get(proto, {})
    is_crit = applies(k, perfil)
    R.lines += [f"### Contagem por classe ({crit.get('familia', 'sem-ruido')})", "",
                "| Classe | Novo | Referência | Razão | Faixa | Resultado |", "|---|---|---|---|---|---|"]
    for c in sorted(set(new.counts) | set(ref.counts)):
        x, z = new.counts.get(c, 0), ref.counts.get(c, 0)
        r = x / z if z else float("nan")
        lo, hi = exc.get(c, k["faixa"])
        if not is_crit or c in k.get("excluir", []) or c in k.get("informativo", []) or not z:
            st = INFO
        else:
            st = R.ok(lo <= r <= hi)
        R.lines.append(f"| {c} | {fmt(x)} | {fmt(z)} | {fmt(r, 3)} | [{fmt(lo, 2)}; {fmt(hi, 2)}] | {st} |")
        if st != INFO:
            R.add(proto, f"contagem {c} em [{fmt(lo, 2)}; {fmt(hi, 2)}]× a referência", st, f"{fmt(r, 3)}×",
                  f"{fmt(x)} contra {fmt(z)}")
    R.lines.append("")


def check_fuzzing(R, proto, new, ref, k):
    f = lambda d: (float((d.src2dst_packets >= k["min_pacotes"]).mean()) if len(d) else float("nan"),
                   float(d.bidirectional_duration_ms.median()) if len(d) else float("nan"))
    (fn, dn), (fr, dr) = f(new.cls("Fuzzing")), f(ref.cls("Fuzzing"))
    R.lines += [f"Fuzzing: fluxos com ≥ {k['min_pacotes']} pacotes de ida: novo {fmt(100 * fn, 2)} %, referência "
                f"{fmt(100 * fr, 2)} %; duração mediana {fmt(dn, 1)} ms × {fmt(dr, 1)} ms (só informação).", ""]
    R.add(proto, f"Fuzzing com ≥ {k['min_pacotes']} pacotes ≥ {fmt(100 * k['frac_min'], 0)} % dos fluxos",
          R.ok(fn >= k["frac_min"]), f"{fmt(100 * fn, 2)} %", f"{fmt(100 * fr, 2)} %")


def check_dos_zenoh(R, proto, new, ref, cal, k, gap):
    feat, qs, m = k["feature"], k["quantis"], k["margem_ms"]
    R.lines += ["### DoS do Zenoh (item 2)", "",
                f"`{feat}` (SYN→RST) por classe; faixa = [ref-cal − {fmt(m, 1)}; ref-cal + {fmt(m, 1)}] ms (B11: só as janelas de "
                f"calibração; a ref inteira aparece só como informação).", "",
                "| Classe | | " + " | ".join(f"p{q}" for q in qs) + " | Fluxos/s por janela (mediana) | SYN-ACK retransmitido |",
                "|---|---|" + "---|" * len(qs) + "---|---|"]
    vals = {}
    for c in k["classes"]:
        dn, dr = new.cls(c), ref.cls(c)
        drc, has_cal = ref_subset(ref, cal, proto, c)
        rows = {}
        for nome, d in (("novo", dn), ("ref inteira", dr), ("ref-cal" if has_cal else "ref-cal (= inteira)", drc)):
            v = d[feat].to_numpy(np.float64)
            qv = np.percentile(v, qs) if len(v) else np.full(len(qs), np.nan)
            pw = per_window(d[TS].to_numpy(np.int64), gap) if len(d) else None
            rate = float((pw.n / pw.dur_s).median()) if pw is not None and len(pw) else float("nan")
            retx = float((d.dst2src_packets > 1).mean()) if len(d) else float("nan")
            rows[nome] = (qv, rate, retx)
            R.lines.append(f"| {c} | {nome} | " + " | ".join(fmt(x, 2) for x in qv) + f" | {fmt(rate, 1)} | {fmt(100 * retx, 2)} % |")
        vals[c] = dn[feat].to_numpy(np.float64), dr[feat].to_numpy(np.float64), drc[feat].to_numpy(np.float64)
        qn, rn, xn = rows["novo"]
        qr = rows["ref inteira"][0]
        kc = [x for x in rows if x.startswith("ref-cal")][0]
        qc, rc, _ = rows[kc]
        for i, q in enumerate(qs):
            lo, hi = qc[i] - m, qc[i] + m   # B11 (PREREG 8.1): só a ref-cal, para não ler janela de teste
            R.add(proto, f"{c}: p{q} de {feat} dentro da faixa", R.ok(lo <= qn[i] <= hi), f"{fmt(qn[i], 2)} ms",
                  f"[{fmt(lo, 2)}; {fmt(hi, 2)}]")
        R.add(proto, f"{c}: fluxos/s por janela ≥ {fmt(k['taxa_janela_min'], 2)}× a ref-cal",
              R.ok(rc > 0 and rn / rc >= k["taxa_janela_min"]), f"{fmt(rn / rc if rc else float('nan'), 3)}×",
              f"{fmt(rn, 1)} contra {fmt(rc, 1)}")
        R.add(proto, f"{c}: SYN-ACK retransmitido ≤ {fmt(100 * k['synack_retx_max'], 1)} %",
              R.ok(xn <= k["synack_retx_max"]), f"{fmt(100 * xn, 2)} %", "")
    R.lines.append("")
    h, l = k["classes"][0], k["classes"][1]
    bn = best_threshold_bal_acc(vals[h][0], vals[l][0])
    br = best_threshold_bal_acc(vals[h][1], vals[l][1])
    bc = best_threshold_bal_acc(vals[h][2], vals[l][2])
    lo, hi = k["separabilidade"]
    R.lines += [f"Separabilidade {h} × {l} (melhor limiar único em `{feat}`, acurácia balanceada): novo {fmt(bn, 3)}, "
                f"ref inteira {fmt(br, 3)}, ref-cal {fmt(bc, 3)} (físico v5: D1 0,757; D1-r2 0,846; v5 emulada 0,998).", ""]
    R.add(proto, f"separabilidade {h}×{l} em [{fmt(lo, 2)}; {fmt(hi, 2)}]", R.ok(lo <= bn <= hi), fmt(bn, 3),
          f"ref {fmt(br, 3)}; ref-cal {fmt(bc, 3)}")


def check_dos_xrce(R, proto, new, ref, k):
    lo, hi = k["faixa"]
    for c in k["classes"]:
        x, z = new.counts.get(c, 0), ref.counts.get(c, 0)
        r = x / z if z else float("nan")
        R.add(proto, f"{c} (XRCE): contagem em [{fmt(lo, 2)}; {fmt(hi, 2)}]×", R.ok(z and lo <= r <= hi), f"{fmt(r, 3)}×",
              f"{fmt(x)} contra {fmt(z)}")


def check_rtt(R, proto, k, rtt: pd.DataFrame | None, new_name, ref_name):
    if rtt is None:
        R.add(proto, f"RTT de handshake: p50 por tipo de janela a ±{fmt(k['tol_p50_ms'], 1)} ms da referência", NA,
              "falta --rtt-csv (medida no pcap, ferramenta do P1)", "")
        return
    d = rtt[rtt.protocolo == proto]
    n, r = d[d.cenario == new_name], d[d.cenario == ref_name]
    if not len(n) or not len(r):
        R.add(proto, "RTT de handshake", NA, f"sem linhas de {new_name} ou {ref_name} no --rtt-csv", "")
        return
    for _, x in n.iterrows():
        y = r[r.tipo_janela == x.tipo_janela]
        if not len(y):
            R.add(proto, f"RTT {x.tipo_janela}", NA, "tipo de janela sem referência", "")
            continue
        y = y.iloc[0]
        R.add(proto, f"RTT {x.tipo_janela}: p50 a ±{fmt(k['tol_p50_ms'], 1)} ms", R.ok(abs(x.p50 - y.p50) <= k["tol_p50_ms"]),
              f"{fmt(x.p50, 2)} ms", f"{fmt(y.p50, 2)} ms")
        if k.get("tol_p10_ms") is not None and "p10" in x:
            R.add(proto, f"RTT {x.tipo_janela}: p10 a ±{fmt(k['tol_p10_ms'], 1)} ms",
                  R.ok(abs(x.p10 - y.p10) <= k["tol_p10_ms"]), f"{fmt(x.p10, 2)} ms", f"{fmt(y.p10, 2)} ms")


def check_benign_zenoh(R, proto, new, ref, k, informativo):
    def m(d):
        b = d.cls("Benign")
        b = b[(b.protocol == 6) & ((b.dst_port == 7447) | (b.src_port == 7447))]
        if not len(b):
            return (float("nan"),) * 3 + (0,)
        lo, hi = k["pausa_ms"]
        p = b[k["feature_pausa"]]
        return (float(((p >= lo) & (p < hi)).mean()), float(b.dst2src_max_piat_ms.median()),
                float((b.bidirectional_max_ps > k["segmento_b"]).mean()), len(b))
    (fn, mn, sn, nn), (fr, mr, sr, nr) = m(new), m(ref)
    lo, hi = k["pausa_ms"]
    R.lines += ["### Benign do Zenoh: tempo (congelamento)", "",
                "| | Fluxos | Maior pausa em [%d; %d) ms | Mediana de dst2src_max_piat_ms | Com segmento > %d B |" %
                (lo, hi, k["segmento_b"]), "|---|---|---|---|---|",
                f"| novo | {fmt(nn)} | {fmt(100 * fn, 1)} % | {fmt(mn, 0)} | {fmt(100 * sn, 2)} % |",
                f"| referência | {fmt(nr)} | {fmt(100 * fr, 1)} % | {fmt(mr, 0)} | {fmt(100 * sr, 2)} % |", ""]
    a, b = k["mediana_dst2src_max_piat_ms"]
    st = (lambda c: INFO) if informativo else R.ok
    R.add(proto, f"Benign: maior pausa em [{lo}; {hi}) ms ≤ {fmt(100 * k['frac_pausa_max'], 0)} %",
          st(fn <= k["frac_pausa_max"]), f"{fmt(100 * fn, 1)} %", f"{fmt(100 * fr, 1)} %")
    R.add(proto, f"Benign: mediana de dst2src_max_piat_ms em [{a}; {b}] ms", st(a <= mn <= b), f"{fmt(mn, 0)} ms",
          f"{fmt(mr, 0)} ms")
    R.add(proto, f"Benign: segmento > {k['segmento_b']} B ≤ {fmt(100 * k['frac_segmento_max'], 1)} %",
          st(sn <= k["frac_segmento_max"]), f"{fmt(100 * sn, 2)} %", f"{fmt(100 * sr, 2)} %")


def check_reconexoes(R, proto, new, ref, k, nos_new, nos_ref):
    def an(d):
        q = d.cls("Benign")
        q = q[q.dst_port == k["porta"]]
        curtos = int((q.src2dst_min_ps < k["min_ps_vida_curta"]).sum())
        moda = int(q.src2dst_max_ps.mode().iloc[0]) if len(q) else -1
        return len(q), curtos, moda
    (an_, sn, mn), (ar, sr, mr) = an(new), an(ref)
    fator = (nos_ref / nos_new) if k.get("normalizar_por_no") else 1.0
    r = (sn * fator / sr) if sr else float("nan")
    lo, hi = k["faixa"]
    R.lines += [f"Anúncios (Benign → porta {k['porta']}): novo {fmt(an_)} fluxos, {fmt(sn)} de vida curta, maior pacote mais "
                f"comum {mn} B; referência {fmt(ar)}, {fmt(sr)}, {mr} B. Nós: novo {nos_new}, referência {nos_ref}"
                + (" (razão por nó)." if fator != 1 else "."), ""]
    R.add(proto, f"anúncios de vida curta (reconexões) em [{fmt(lo, 2)}; {fmt(hi, 2)}]× a referência"
          + (" por nó" if fator != 1 else ""), R.ok(sr and lo <= r <= hi), f"{fmt(r, 3)}×", f"{fmt(sn)} contra {fmt(sr)}")
    R.add(proto, f"maior pacote mais comum do anúncio = {k['maior_pacote_b']} B", R.ok(mn == k["maior_pacote_b"]),
          f"{mn} B", f"{mr} B")


def check_df(R, proto, new, ref, cal, k):
    mc = k["multicast"][proto]

    def shape(d):
        u = d[(d.protocol == 17) & (d.dst_ip.astype(str) == mc)]
        big = u[u.src2dst_packets > k["limiar_longo"]]
        t = u[(u.src2dst_packets <= k["limiar_longo"]) & u.src_port.isin(set(big.src_port)) &
              u.src_ip.astype(str).isin(set(big.src_ip.astype(str)))]
        return dict(longos=len(big), caudas=len(t), frac=len(t) / len(big) if len(big) else float("nan"),
                    pk=float(t.src2dst_packets.median()) if len(t) else float("nan"))
    sn = shape(new.cls("DiscoveryFlood"))
    drc, has_cal = ref_subset(ref, cal, proto, "DiscoveryFlood")
    sr = shape(drc)
    tag = "ref-cal" if has_cal else "ref inteira"
    R.lines += ["### DiscoveryFlood: cauda", "", "| | Longos | Caudas | Caudas por longo | Pacotes da cauda (mediana) |",
                "|---|---|---|---|---|", f"| novo | {sn['longos']} | {sn['caudas']} | {fmt(sn['frac'], 2)} | {fmt(sn['pk'], 0)} |",
                f"| {tag} | {sr['longos']} | {sr['caudas']} | {fmt(sr['frac'], 2)} | {fmt(sr['pk'], 0)} |", ""]
    R.add(proto, f"DF: caudas por longo a ±{fmt(k['tol_frac_cauda'], 2)} da {tag}",
          R.ok(abs(sn["frac"] - sr["frac"]) <= k["tol_frac_cauda"]), fmt(sn["frac"], 2), fmt(sr["frac"], 2))
    lo, hi = k["faixa_pacotes_cauda"]
    r = sn["pk"] / sr["pk"] if sr["pk"] else float("nan")
    R.add(proto, f"DF: mediana de pacotes da cauda em [{fmt(lo, 1)}; {fmt(hi, 1)}]× a {tag}", R.ok(lo <= r <= hi),
          f"{fmt(sn['pk'], 0)} ({fmt(r, 2)}×)", fmt(sr["pk"], 0))


def check_padding(R, proto, new, ref, k):
    def f(d):
        a = d.pad.get(d.broker, [0, 0])
        return a[1] / a[0] if a[0] else float("nan")
    fn, fr = f(new), f(ref)
    R.lines += [f"Padding: fluxos para o broker ({new.broker} / ref {ref.broker}) com menor pacote de ida < {k['min_b']} B: "
                f"novo {fmt(100 * fn, 3)} %, referência {fmt(100 * fr, 3)} %.", ""]
    R.add(proto, f"padding: menor pacote de ida < {k['min_b']} B ≤ {fmt(100 * k['frac_max'], 1)} %", R.ok(fn <= k["frac_max"]),
          f"{fmt(100 * fn, 3)} %", f"{fmt(100 * fr, 3)} %")


def check_scan_udp(R, proto, new, ref, k):
    rn = new.scan_udp["7447"] / new.scan_udp["7446"] if new.scan_udp["7446"] else float("nan")
    rr = ref.scan_udp["7447"] / ref.scan_udp["7446"] if ref.scan_udp["7446"] else float("nan")
    lo, hi = k["faixa"]
    R.add(proto, f"Scan: razão de sondas UDP 7447:7446 em [{fmt(lo, 2)}; {fmt(hi, 2)}]", R.ok(lo <= rn <= hi),
          f"{new.scan_udp['7447']}:{new.scan_udp['7446']} ({fmt(rn, 2)})",
          f"{ref.scan_udp['7447']}:{ref.scan_udp['7446']} ({fmt(rr, 2)})")


def check_fundidos(R, proto, new, ref, k):
    mx = k["max_pacotes"][proto]
    for c in k["classes"]:
        f = lambda d: float((d.cls(c).bidirectional_packets > mx).mean()) if len(d.cls(c)) else float("nan")
        fn, fr = f(new), f(ref)
        R.add(proto, f"{c}: fluxos com > {mx} pacotes ≤ {fmt(100 * k['frac_max'], 2)} %", R.ok(fn <= k["frac_max"]),
              f"{fmt(100 * fn, 3)} %", f"{fmt(100 * fr, 3)} %")


def check_netsecbed(R, proto, new, ref, cal, k, gap):
    campo = k["campo_pacotes"]
    lo, hi = k["faixa_pacotes_janela"]
    R.lines += ["### NetSecBed: pacotes por janela", "", f"Pacotes = `{campo}`; janela = intervalo > {gap} ms entre fluxos.", "",
                "| Classe | Janelas novo/ref | Pacotes por janela novo | ref | Razão | Fluxos por janela novo | ref | Razão |",
                "|---|---|---|---|---|---|---|---|"]
    for c in sorted(set(ref.counts) - {"Benign"}):
        dn = new.cls(c)
        dr, has_cal = ref_subset(ref, cal, proto, c)
        if c in BIG and campo not in dn.columns:
            raise SystemExit(f"campo {campo} não está nas colunas mínimas de {c}")
        pn = per_window(dn[TS].to_numpy(np.int64), gap, dn[campo].to_numpy(np.float64)) if len(dn) else None
        pr = per_window(dr[TS].to_numpy(np.int64), gap, dr[campo].to_numpy(np.float64)) if len(dr) else None
        wn, wr = (len(pn) if pn is not None else 0), (len(pr) if pr is not None else 0)
        kpn = pn.soma.sum() / wn if wn else float("nan")
        kpr = pr.soma.sum() / wr if wr else float("nan")
        fpn = pn.n.sum() / wn if wn else float("nan")
        fpr = pr.n.sum() / wr if wr else float("nan")
        rp, rf = (kpn / kpr if kpr else float("nan")), (fpn / fpr if fpr else float("nan"))
        R.lines.append(f"| {c} | {wn}/{wr} | {fmt(kpn, 0)} | {fmt(kpr, 0)} | {fmt(rp, 2)} | {fmt(fpn, 1)} | {fmt(fpr, 1)} | {fmt(rf, 2)} |")
        R.add(proto, f"{c}: pacotes por janela em [{fmt(lo, 2)}; {fmt(hi, 2)}]× a {'ref-cal' if has_cal else 'ref inteira'}",
              R.ok(lo <= rp <= hi), f"{fmt(rp, 3)}×", f"{fmt(kpn, 0)} contra {fmt(kpr, 0)}")
        if "UdpDos" in c:
            a, b = k["udpdos_faixa_fluxos_janela"]
            R.add(proto, f"{c}: fluxos por janela em [{fmt(a, 2)}; {fmt(b, 2)}]×", R.ok(a <= rf <= b), f"{fmt(rf, 3)}×",
                  f"{fmt(fpn, 1)} contra {fmt(fpr, 1)}")
        if "DiscoveryPoison" in c:
            R.add(proto, f"{c}: {k['dp_janelas']} janela(s)", R.ok(wn == k["dp_janelas"]), str(wn), str(wr))
            sem = float((dn.dst2src_packets == 0).mean()) if len(dn) else float("nan")
            semr = float((dr.dst2src_packets == 0).mean()) if len(dr) else float("nan")
            R.add(proto, f"{c}: sem resposta (dst2src = 0) ≥ {fmt(100 * k['dp_frac_sem_resposta_min'], 0)} %",
                  R.ok(sem >= k["dp_frac_sem_resposta_min"]), f"{fmt(100 * sem, 1)} %", f"{fmt(100 * semr, 1)} %")
            mn = int(dn.src2dst_max_ps.mode().iloc[0]) if len(dn) else -1
            mr = int(dr.src2dst_max_ps.mode().iloc[0]) if len(dr) else -1
            alvo = k.get("dp_tamanho_b")
            R.add(proto, f"{c}: tamanho da sonda = referência" + (f" = {alvo} B" if alvo else ""),
                  R.ok(mn == mr and (alvo is None or mn == alvo)), f"{mn} B", f"{mr} B")
    R.lines.append("")


# ---------------------------------------------------------------- principal
def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", required=True, help="raiz com datasets-<família>/")
    ap.add_argument("--new", required=True)
    ap.add_argument("--ref", default="D1-v6")
    ap.add_argument("--prereg", default="docs/v6/PREREG.md")
    ap.add_argument("--cal-windows", default="docs/v6/janelas-calibracao.csv")
    ap.add_argument("--cal-cenario", default=None, help="nome da referência no CSV de janelas (padrão: --ref)")
    ap.add_argument("--rtt-csv", default=None)
    ap.add_argument("--perfil", choices=["D2", "D3", "NetSecBed"], default=None)
    ap.add_argument("--protos", nargs="+", default=["xrce", "zenoh"])
    ap.add_argument("--nos-new", type=int, default=None)
    ap.add_argument("--nos-ref", type=int, default=None)
    ap.add_argument("--chunksize", type=int, default=500_000)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    root = Path(a.root)
    rel = lambda p: Path(p) if Path(p).is_absolute() or Path(p).exists() else root / p
    prereg_p = rel(a.prereg)
    if not prereg_p.exists():
        raise SystemExit(f"falta {prereg_p} (antes do congelamento use --prereg docs/v6/PREREG-rascunho.md)")
    crit = read_prereg(prereg_p)
    perfil = a.perfil or ("D3" if a.new.startswith("D3") else "NetSecBed" if a.new.startswith("NetSecBed") else "D2")
    gap = int(crit.get("win_gap_ms", {}).get(perfil, 60000))
    nos = crit.get("nos", {})
    nos_new = a.nos_new or int(nos.get(perfil, 3))
    nos_ref = a.nos_ref or int(nos.get("D1", 3))
    cal_p = rel(a.cal_windows) if a.cal_windows else None
    cal = CalWindows(cal_p, a.cal_cenario or a.ref, int(crit.get("margem_janela_ms", 30000)))
    rtt = pd.read_csv(rel(a.rtt_csv)) if a.rtt_csv else None
    fam = crit.get("familia", "sem-ruido")

    R = Report()
    valido = bool(crit.get("congelado")) and cal.ok
    hdr = [f"# Conferência de rede da v6: {a.new} × {a.ref} (perfil {perfil})", ""]
    if not valido:
        motivos = ([] if crit.get("congelado") else ["o PREREG lido não está congelado"]) + \
                  ([] if cal.ok else ["faltam as janelas de calibração da referência (usei a referência inteira)"])
        hdr += [f"> **NÃO VALE COMO ACEITE:** {'; '.join(motivos)}.", ""]
    hdr += ["Gerado por `processing/verify_v6.py`. Só estatística de rede; nenhum classificador.", "",
            f"- PREREG: `{a.prereg}` (versão `{crit.get('versao')}`, congelado = {crit.get('congelado')}, sha256 `{sha256(prereg_p)}`)",
            f"- Janelas de calibração: `{a.cal_windows}`" + (f" (sha256 `{sha256(cal_p)}`, cenário `{a.cal_cenario or a.ref}`)"
                                                                if cal.ok else " — **ausentes ou sem linhas da referência**"),
            f"- Família: datasets-{fam}; janela por intervalo > {gap} ms; nós novo/ref = {nos_new}/{nos_ref}"
            + (f" (aviso: a lista de janelas foi feita na família {', '.join(cal.familia)}; vale só pelo horário das "
               f"janelas, com margem de {int(crit.get('margem_janela_ms', 30000)) // 1000} s)"
               if cal.familia and cal.familia != [fam] else ""),
            f"- RTT: " + (f"`{a.rtt_csv}`" if rtt is not None else "sem --rtt-csv (linha não avaliada)"), ""]

    for proto in a.protos:
        pn = root / f"datasets-{fam}" / a.new / f"dataset-{proto}.csv"
        pr = root / f"datasets-{fam}" / a.ref / f"dataset-{proto}.csv"
        if not pn.exists() or not pr.exists():
            R.add(proto, "arquivos do dataset", NA, f"falta {pn if not pn.exists() else pr}", "")
            continue
        new = Data(pn, proto, crit.get("ip_atacante_sufixo", ".102"), a.chunksize)
        ref = Data(pr, proto, crit.get("ip_atacante_sufixo", ".102"), a.chunksize)
        R.lines += [f"## {proto}", "", f"Broker inferido: novo {new.broker}, referência {ref.broker}.", ""]
        if "contagem" in crit:
            check_counts(R, perfil, proto, new, ref, crit)
        if proto == "xrce" and applies(crit.get("fuzzing_xrce", {}), perfil):
            check_fuzzing(R, proto, new, ref, crit["fuzzing_xrce"])
        if proto == "zenoh" and applies(crit.get("dos_zenoh", {}), perfil):
            check_dos_zenoh(R, proto, new, ref, cal, crit["dos_zenoh"], gap)
        if proto == "xrce" and applies(crit.get("dos_xrce", {}), perfil):
            check_dos_xrce(R, proto, new, ref, crit["dos_xrce"])
        if applies(crit.get("rtt", {}), perfil):
            check_rtt(R, proto, crit["rtt"], rtt, a.new, a.ref)
        bz = crit.get("benign_zenoh_tempo", {})
        if proto == "zenoh" and (applies(bz, perfil) or perfil in bz.get("informativo_em", [])):
            check_benign_zenoh(R, proto, new, ref, bz, informativo=not applies(bz, perfil))
        if proto == "xrce" and applies(crit.get("benign_xrce_reconexoes", {}), perfil):
            check_reconexoes(R, proto, new, ref, crit["benign_xrce_reconexoes"], nos_new, nos_ref)
        if applies(crit.get("discoveryflood", {}), perfil):
            check_df(R, proto, new, ref, cal, crit["discoveryflood"])
        if applies(crit.get("padding", {}), perfil):
            check_padding(R, proto, new, ref, crit["padding"])
        if proto == "zenoh" and applies(crit.get("scan_zenoh_udp", {}), perfil):
            check_scan_udp(R, proto, new, ref, crit["scan_zenoh_udp"])
        if applies(crit.get("fundidos", {}), perfil):
            check_fundidos(R, proto, new, ref, crit["fundidos"])
        if applies(crit.get("netsecbed", {}), perfil):
            check_netsecbed(R, proto, new, ref, cal, crit["netsecbed"], gap)
        del new, ref

    # Limites registrados (PREREG 8A): uma linha que REPROVOU e casa com um item de "limites" (perfil, protocolo e
    # regex no nome da verificação) sai como LIMITE <id>. Não conta como reprovação, mas fica contada e listada.
    # Linha reprovada que não casa com nenhum limite continua REPROVOU (PREREG 9: nova decisão escrita).
    for c in R.checks:
        if c["resultado"] != FAIL:
            continue
        for l in crit.get("limites", []):
            if perfil in l.get("perfis", []) and c["protocolo"] in l.get("protocolos", []) \
                    and re.search(l["verificacao"], c["verificacao"]):
                c["resultado"] = f"{LIM} {l['id']}"; c["limite"] = l["id"]
                break
    crit_rows = [c for c in R.checks if c["resultado"] != INFO]
    n_ok = sum(c["resultado"] == PASS for c in crit_rows)
    n_fail = sum(c["resultado"] == FAIL for c in crit_rows)
    n_lim = sum(c["resultado"].startswith(LIM) for c in crit_rows)
    n_na = sum(c["resultado"] == NA for c in crit_rows)
    L = hdr + R.lines + ["## Verificações", "", "| Protocolo | Verificação | Resultado | Valor | Referência |", "|---|---|---|---|---|"]
    L += [f"| {c['protocolo']} | {c['verificacao']} | {('**' + c['resultado'] + '**') if c['resultado'] in (FAIL, NA) or c['resultado'].startswith(LIM) else c['resultado']} "
          f"| {c['valor']} | {c['referencia']} |" for c in R.checks]
    L += ["", f"**{n_ok} de {len(crit_rows)} verificações passaram; {n_fail} reprovaram; {n_lim} são limites registrados "
          f"(PREREG 8A); {n_na} não avaliadas.**"
          + ("" if valido else " (NÃO VALE COMO ACEITE: ver o topo.)")]
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(L) + "\n", encoding="utf-8")
    Path(str(out) + ".json").write_text(json.dumps(dict(
        novo=a.new, ref=a.ref, perfil=perfil, prereg=str(a.prereg), prereg_sha256=sha256(prereg_p),
        prereg_versao=crit.get("versao"), congelado=bool(crit.get("congelado")), janelas_calibracao=cal.ok,
        vale_como_aceite=valido and n_fail == 0 and n_na == 0, passou=n_ok, reprovou=n_fail, limites=n_lim,
        limites_ids=sorted({c["limite"] for c in R.checks if c.get("limite")}), nao_avaliado=n_na,
        verificacoes=R.checks), ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    print("\n".join(L[-len(R.checks) - 3:]))
    sys.exit(2 if n_fail else 3 if n_na else 0 if valido else 4)


if __name__ == "__main__":
    main()
