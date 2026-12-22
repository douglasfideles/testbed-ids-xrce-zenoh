#!/usr/bin/env python3
"""Compara um cenário emulado NOVO (ex.: D2-wifi) com o D1, ao lado dos D2 anteriores.

Roda só sobre os caches de class_cache.py (segundos; não relê os CSVs grandes). Responde:
  1. O cenário novo fechou os artefatos conhecidos? (padding de 60 B, timestamp TCP, DHCP,
     ICMP no MitM, anúncios do broker)                                  -> checagens.csv
  2. Descontado o cabeçalho, o payload de cada classe bate com o D1? Separado por PAPEL do
     fluxo, para não confundir tráfego da classe com fluxo auxiliar     -> payload_por_papel.csv
  3. O ranking de features por ataque concorda com o do D1? Mesmo score do artigo
     (média de |2·AUC−1| e KS, sem classificador), features brutas e com o cabeçalho
     descontado; o par D1×D1-r2 dá o piso físico×físico                 -> rank_agreement.csv
  4. Onde o score de uma feature ainda diverge do D1                    -> score_gaps.csv
Tudo resumido em RESUMO.md.

Família dos dados: payload e checagens usam datasets-sem-ruido (tem ICMP, DHCP e fluxos
auxiliares); ranking usa datasets-limpos (mesma base da Tabela de ranking do artigo).

Uso:
  analyze_d2_variant.py --new D2-wifi [--ref D1] [--others D2 D2-netimpair] [--floor D1-r2]
                        [--out docs/analise-d2-wifi]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import spearmanr

sys.path.insert(0, str(Path(__file__).resolve().parent))
import class_cache as cc  # noqa: E402
from analyze_feature_importance import compare  # noqa: E402
from flowroles import add_payload, is_flag, payload_features  # noqa: E402

PROTOS = [("xrce", "XRCE-DDS"), ("zenoh", "Zenoh")]
ATTACKS = ["DoS-Heavy", "DoS-Light", "Fuzzing", "Scan", "DiscoveryFlood", "RoguePublisher", "MitM"]
CLASSES = ["Benign"] + ATTACKS
OWN_ROLE = {"DiscoveryFlood": "descoberta-multicast"}       # demais classes: "servico"
RANK_CAP = 6000                                              # fluxos por classe, como no artigo
RANK_SEED = 20261123


def fmt(x, d=1) -> str:
    if x is None or (isinstance(x, float) and not np.isfinite(x)):
        return "—"
    if isinstance(x, (int, np.integer)):
        return f"{int(x):,}".replace(",", ".")
    return f"{x:,.{d}f}".replace(",", "X").replace(".", ",").replace("X", ".")


def md_table(header: list[str], rows: list[list[str]]) -> str:
    out = ["| " + " | ".join(header) + " |", "|" + "|".join(["---"] * len(header)) + "|"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(out)


def med(s: pd.Series) -> float:
    s = s.dropna()
    return float(s.median()) if len(s) else float("nan")


# ------------------------------------------------------------------ carga
def load_all(scenarios: list[str], family: str) -> dict:
    data = {}
    for sc in scenarios:
        for p, _ in PROTOS:
            if cc.exists(family, sc, p):
                data[(sc, p)] = cc.load(family, sc, p)
            else:
                print(f"AVISO: sem cache {family}/{sc}/{p}; cenário fica de fora nessa parte", flush=True)
    return data


# ------------------------------------------------------------------ 2) payload por papel
def payload_tables(data: dict, scenarios: list[str]) -> pd.DataFrame:
    rows = []
    for (sc, p), d in data.items():
        s = add_payload(d["sample"])
        for cls in CLASSES:
            total = d["totals"].get(cls, 0)
            if not total:
                continue
            sub = s[s["Attack_Type"] == cls]
            parts = [("TODOS", sub, total)]
            for role in sorted({r for (c, r) in d["role_stats"] if c == cls}):
                parts.append((role, sub[sub["papel"] == role], d["role_stats"][(cls, role)]["n"]))
            for role, part, n in parts:
                rows.append(dict(
                    protocolo=p, classe=cls, papel=role, cenario=sc, fluxos=n,
                    pct_da_classe=round(100 * n / total, 2), amostra=len(part),
                    med_src2dst_min_ps=med(part["src2dst_min_ps"]),
                    med_src2dst_min_pl=med(part["src2dst_min_pl"]),
                    med_src2dst_mean_pl=med(part["src2dst_mean_pl"]),
                    med_dst2src_min_pl=med(part["dst2src_min_pl"]),
                    med_dst2src_mean_pl=med(part["dst2src_mean_pl"]),
                    med_pacotes=med(part["bidirectional_packets"])))
    df = pd.DataFrame(rows)
    df["cenario"] = pd.Categorical(df["cenario"], scenarios, ordered=True)
    return df.sort_values(["protocolo", "classe", "papel", "cenario"]).reset_index(drop=True)


def payload_md(pay: pd.DataFrame, scenarios: list[str]) -> str:
    out = []
    for p, pname in PROTOS:
        rows = []
        for cls in CLASSES:
            own = OWN_ROLE.get(cls, "servico")
            for label, role in (("classe inteira", "TODOS"), (f"só {own}", own)):
                r = [cls, label]
                for sc in scenarios:
                    x = pay[(pay.protocolo == p) & (pay.classe == cls) & (pay.papel == role)
                            & (pay.cenario == sc)]
                    r.append("—" if x.empty else
                             f"{fmt(x.med_src2dst_min_pl.iloc[0])} / {fmt(x.med_src2dst_mean_pl.iloc[0])}")
                rows.append(r)
        out.append(f"**{pname}** (mediana do payload `src2dst`: mínimo / médio, em bytes)\n\n"
                   + md_table(["Classe", "Recorte"] + scenarios, rows))
    return "\n\n".join(out)


def volume_md(data: dict, scenarios: list[str], ref: str) -> str:
    out = []
    for p, pname in PROTOS:
        rows = []
        for cls in CLASSES:
            base = data.get((ref, p), {}).get("totals", {}).get(cls, 0)
            r = [cls]
            for sc in scenarios:
                d = data.get((sc, p))
                if d is None:
                    r.append("—")
                    continue
                n = d["totals"].get(cls, 0)
                r.append(fmt(int(n)) if sc == ref or not base else f"{fmt(int(n))} ({fmt(n / base, 2)}×)")
            rows.append(r)
        out.append(f"**{pname}** (fluxos por classe em `datasets-sem-ruido`; entre parênteses, razão para o {ref})\n\n"
                   + md_table(["Classe"] + scenarios, rows))
    return "\n\n".join(out)


def composition_md(pay: pd.DataFrame, scenarios: list[str]) -> str:
    out = []
    for p, pname in PROTOS:
        rows = []
        for cls in ("Benign", "MitM", "DiscoveryFlood", "RoguePublisher"):
            sub = pay[(pay.protocolo == p) & (pay.classe == cls) & (pay.papel != "TODOS")]
            for role in sorted(sub.papel.unique()):
                r = [cls, role]
                for sc in scenarios:
                    x = sub[(sub.papel == role) & (sub.cenario == sc)]
                    r.append("—" if x.empty else
                             f"{fmt(int(x.fluxos.iloc[0]))} ({fmt(x.pct_da_classe.iloc[0])} %)")
                rows.append(r)
        out.append(f"**{pname}** (fluxos por papel; % da classe)\n\n"
                   + md_table(["Classe", "Papel"] + scenarios, rows))
    return "\n\n".join(out)


# ------------------------------------------------------------------ 1) checagens
def _hist_frac_below(d: dict, cls: str, col: str, limit: float) -> float:
    h = d["minps"].get(cls, {}).get(col, {})
    n = sum(h.values())
    return 100 * sum(c for v, c in h.items() if 0 < v < limit) / n if n else float("nan")


def _hist_median(d: dict, cls: str, col: str) -> float:
    h = sorted((v, c) for v, c in d["minps"].get(cls, {}).get(col, {}).items() if v > 0)
    n = sum(c for _, c in h)
    acc = 0
    for v, c in h:
        acc += c
        if acc >= n / 2:
            return float(v)
    return float("nan")


def _sel(d: dict, cls: str, role: str) -> pd.DataFrame:
    s = d["sample"]
    return s[(s["Attack_Type"] == cls) & (s["papel"] == role)]


def _dhcp(d: dict) -> float:
    """O sem-ruído já vem sem DHCP; a contagem está no relatório da limpeza (clean_dataset.py)."""
    rep = d.get("report")
    if not rep:
        return float("nan")
    return float(sum(rep.get("removidos_por_motivo", {}).get("DHCP", {}).values()))


def checks(data: dict, scenarios: list[str], ref: str, base: str | None, new: str) -> pd.DataFrame:
    """Uma linha por métrica; uma coluna por cenário. Veredito do cenário novo contra o D1."""
    defs = [
        # (ajuste, protocolo, métrica, função(cache) -> valor)
        ("Padding 60 B", "xrce", "DoS-Heavy: mediana do menor quadro src2dst (B)",
         lambda d: _hist_median(d, "DoS-Heavy", "src2dst_min_ps")),
        ("Padding 60 B", "xrce", "DoS-Heavy: % de fluxos com menor quadro < 60 B",
         lambda d: _hist_frac_below(d, "DoS-Heavy", "src2dst_min_ps", 60)),
        ("Padding 60 B", "zenoh", "DoS-Heavy: mediana do menor quadro src2dst (B)",
         lambda d: _hist_median(d, "DoS-Heavy", "src2dst_min_ps")),
        ("Padding 60 B", "zenoh", "DoS-Heavy: % de fluxos com menor quadro < 60 B",
         lambda d: _hist_frac_below(d, "DoS-Heavy", "src2dst_min_ps", 60)),
        ("Timestamp TCP", "zenoh", "Benign nó→broker: mediana do tamanho médio do pacote (B)",
         lambda d: med(_sel(d, "Benign", "servico")["src2dst_mean_ps"])),
        ("Timestamp TCP", "zenoh", "Benign broker→nó: mediana do menor quadro (B)",
         lambda d: med(_sel(d, "Benign", "servico")["dst2src_min_ps"].replace(0, np.nan))),
        ("DHCP", "xrce", "Fluxos DHCP na captura (removidos na limpeza)", _dhcp),
        ("DHCP", "zenoh", "Fluxos DHCP na captura (removidos na limpeza)", _dhcp),
        ("Volume", "xrce", "Scan: fluxos", lambda d: d["totals"].get("Scan", 0)),
        ("Volume", "zenoh", "Scan: fluxos", lambda d: d["totals"].get("Scan", 0)),
        ("Volume", "xrce", "DoS-Heavy: fluxos", lambda d: d["totals"].get("DoS-Heavy", 0)),
        ("Volume", "zenoh", "DoS-Heavy: fluxos", lambda d: d["totals"].get("DoS-Heavy", 0)),
        ("ICMP no MitM", "xrce", "MitM: fluxos ICMP",
         lambda d: d["role_stats"].get(("MitM", "icmp"), {}).get("n", 0)),
        ("ICMP no MitM", "xrce", "MitM: mediana do menor quadro ICMP src2dst (B)",
         lambda d: med(_sel(d, "MitM", "icmp")["src2dst_min_ps"])),
        ("ICMP no MitM", "zenoh", "MitM: fluxos ICMP",
         lambda d: d["role_stats"].get(("MitM", "icmp"), {}).get("n", 0)),
        ("Anúncio do broker", "xrce", "Benign: payload do anúncio do Agent (UDP 7400, B)",
         lambda d: med(add_payload(_sel(d, "Benign", "descoberta-multicast"))["src2dst_min_pl"])),
        ("Anúncio do broker", "xrce", "Benign: endereços de origem do anúncio do Agent",
         lambda d: _sel(d, "Benign", "descoberta-multicast")["src_ip"].nunique()),
        ("Anúncio do broker", "xrce", "Benign: % dos fluxos que são anúncio do Agent",
         lambda d: 100 * d["role_stats"].get(("Benign", "descoberta-multicast"), {}).get("n", 0)
         / max(d["totals"].get("Benign", 0), 1)),
        ("Anúncio do broker", "zenoh", "DiscoveryFlood: payload da resposta do router ao atacante (B)",
         lambda d: med(add_payload(_sel(d, "DiscoveryFlood", "broker->atacante"))["src2dst_min_pl"])),
        ("Tráfego da classe", "xrce", "Benign nó↔Agent: mediana do payload médio src2dst (B)",
         lambda d: med(add_payload(_sel(d, "Benign", "servico"))["src2dst_mean_pl"])),
        ("Tráfego da classe", "zenoh", "Benign nó↔router: mediana do payload médio src2dst (B)",
         lambda d: med(add_payload(_sel(d, "Benign", "servico"))["src2dst_mean_pl"])),
        ("Tráfego da classe", "xrce", "DiscoveryFlood: pacotes por fluxo de flood (mediana)",
         lambda d: med(_sel(d, "DiscoveryFlood", "descoberta-multicast")["src2dst_packets"])),
        ("Tráfego da classe", "zenoh", "DiscoveryFlood: pacotes por fluxo de flood (mediana)",
         lambda d: med(_sel(d, "DiscoveryFlood", "descoberta-multicast")["src2dst_packets"])),
    ]
    rows = []
    for ajuste, p, nome, fn in defs:
        r = dict(ajuste=ajuste, protocolo=p, metrica=nome)
        for sc in scenarios:
            d = data.get((sc, p))
            try:
                r[sc] = float(fn(d)) if d is not None else float("nan")
            except Exception as e:                       # classe ausente no cenário
                r[sc] = float("nan")
                print(f"AVISO: checagem '{nome}' falhou em {sc}/{p}: {e}", flush=True)
        a, n = r.get(ref, np.nan), r.get(new, np.nan)
        b = r.get(base, np.nan) if base else np.nan
        tol = max(0.5, 0.02 * abs(a)) if np.isfinite(a) else np.nan
        if not (np.isfinite(a) and np.isfinite(n)):
            v = "sem dado"
        elif abs(n - a) <= tol:
            v = "igual ao D1"
        elif np.isfinite(b) and abs(n - a) < abs(b - a) - 1e-9:
            v = f"mais perto do D1 que o {base}"
        elif np.isfinite(b) and abs(n - b) <= max(0.5, 0.02 * abs(b)):
            v = f"igual ao {base}"
        else:
            v = "diferente do D1"
        r["veredito_" + new] = v
        rows.append(r)
    return pd.DataFrame(rows)


def checks_md(chk: pd.DataFrame, scenarios: list[str], new: str) -> str:
    rows = []
    for d in chk.to_dict("records"):                 # nomes de cenário têm hífen: nada de itertuples
        vals = []
        for sc in scenarios:
            x = d[sc]
            vals.append("—" if not np.isfinite(x) else fmt(int(x)) if float(x).is_integer() else fmt(x))
        rows.append([d["ajuste"], dict(PROTOS)[d["protocolo"]], d["metrica"]] + vals + [d["veredito_" + new]])
    return md_table(["Ajuste", "Protocolo", "Métrica"] + scenarios + [f"{new} × D1"], rows)


# ------------------------------------------------------------------ 3) ranking
def rank_scores(data: dict) -> pd.DataFrame:
    rows = []
    for (sc, p), d in data.items():
        feats = d["meta"]["features"]
        s = d["sample"].sample(frac=1.0, random_state=RANK_SEED)       # embaralha e corta por classe
        s = s[s.groupby("Attack_Type").cumcount() < RANK_CAP].reset_index(drop=True)
        pl = add_payload(s)
        s_pl = s.copy()
        for raw, col in payload_features(feats).items():
            s_pl[raw] = pl[col].fillna(0.0)             # direção vazia = 0, como na feature bruta
        for variante, smp in (("bruto", s), ("payload", s_pl)):
            present = [a for a in ATTACKS if (smp["Attack_Type"] == a).sum() >= 20]
            for attack in present:
                rows += [dict(r, variante=variante) for r in compare(smp, feats, sc, p, attack)]
            rows += [dict(r, variante=variante) for r in compare(smp, feats, sc, p, "ALL_ATTACKS")]
            no_dos = smp[~smp["Attack_Type"].isin(["DoS-Heavy", "DoS-Light"])]
            rows += [dict(r, variante=variante, attack="ALL_NO_DOS")
                     for r in compare(no_dos, feats, sc, p, "ALL_ATTACKS")]
    return pd.DataFrame(rows)


def rank_agreement(scores: pd.DataFrame, ref: str, scenarios: list[str]) -> pd.DataFrame:
    rows = []
    for variante in ("bruto", "payload"):
        for p, _ in PROTOS:
            s = scores[(scores.variante == variante) & (scores.protocol == p)]
            if p == "xrce":                              # flags TCP são constantes em UDP
                s = s[~s.feature.map(is_flag)]
            for attack in ATTACKS + ["ALL_NO_DOS", "ALL_ATTACKS"]:
                a = s[(s.attack == attack) & (s.scenario == ref)].set_index("feature")["score"]
                for sc in scenarios:
                    if sc == ref:
                        continue
                    b = s[(s.attack == attack) & (s.scenario == sc)].set_index("feature")["score"]
                    if a.empty or b.empty:
                        continue
                    common = a.index.intersection(b.index)
                    rho = spearmanr(a[common], b[common]).correlation
                    rows.append(dict(
                        variante=variante, protocolo=p, ataque=attack, par=f"{ref}-{sc}", cenario=sc,
                        features=len(common), spearman=round(float(rho), 3),
                        top10_comum=len(set(a.nlargest(10).index) & set(b.nlargest(10).index)),
                        saturadas_ref=int((a >= 0.99).sum()), saturadas_cenario=int((b >= 0.99).sum())))
    return pd.DataFrame(rows)


def rank_md(agr: pd.DataFrame, ref: str, scenarios: list[str]) -> str:
    out = []
    others = [s for s in scenarios if s != ref]
    for variante, titulo in (("bruto", "features brutas"), ("payload", "tamanhos com cabeçalho descontado")):
        for p, pname in PROTOS:
            sub = agr[(agr.variante == variante) & (agr.protocolo == p)]
            if sub.empty:
                continue
            rows = []
            for attack in ATTACKS + ["ALL_NO_DOS", "ALL_ATTACKS"]:
                r = [{"ALL_NO_DOS": "Todos (sem DoS)", "ALL_ATTACKS": "Todos"}.get(attack, attack)]
                for sc in others:
                    x = sub[(sub.ataque == attack) & (sub.cenario == sc)]
                    r.append("—" if x.empty else f"{fmt(x.spearman.iloc[0], 2)} ({int(x.top10_comum.iloc[0])})")
                rows.append(r)
            n = int(sub.features.max())
            out.append(f"**{pname}, {titulo}** ({n} features): ρ de Spearman com o {ref} (top-10 em comum)\n\n"
                       + md_table(["Ataque"] + [f"{ref}×{s}" for s in others], rows))
    return "\n\n".join(out)


def score_gaps(scores: pd.DataFrame, ref: str, scenarios: list[str]) -> pd.DataFrame:
    s = scores[(scores.variante == "bruto") & scores.attack.isin(ATTACKS)]
    wide = s.pivot_table(index=["protocol", "attack", "feature", "family"], columns="scenario",
                         values="score").reset_index()
    for sc in scenarios:
        if sc != ref and sc in wide and ref in wide:
            wide[f"gap_{sc}"] = wide[sc] - wide[ref]
    return wide.round(3)


def gaps_md(gaps: pd.DataFrame, ref: str, base: str | None, new: str, top: int = 15) -> str:
    col = f"gap_{new}"
    if col not in gaps:
        return "_(sem cache `limpos` do cenário novo)_"
    g = gaps.dropna(subset=[col]).copy()
    g = g.reindex(g[col].abs().sort_values(ascending=False).index).head(top)
    cols = [ref] + ([base] if base and base in g else []) + [new]
    rows = [[dict(PROTOS)[r["protocol"]], r["attack"], f"`{r['feature']}`"]
            + [fmt(r[c], 2) for c in cols] for _, r in g.iterrows()]
    return md_table(["Protocolo", "Ataque", "Feature"] + [f"score {c}" for c in cols], rows)


# ------------------------------------------------------------------ main
def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--new", required=True, help="cenário emulado novo (pasta em datasets-*/)")
    ap.add_argument("--ref", default="D1")
    ap.add_argument("--others", nargs="*", default=["D2", "D2-netimpair"])
    ap.add_argument("--floor", default="D1-r2", help="réplica física (piso físico×físico); '' desliga")
    ap.add_argument("--out", type=Path, default=None)
    a = ap.parse_args()
    out = a.out or cc.ROOT / "docs" / f"analise-{a.new.lower()}"
    out.mkdir(parents=True, exist_ok=True)
    scenarios = [a.ref] + ([a.floor] if a.floor else []) + [s for s in a.others if s != a.new] + [a.new]
    base = next((s for s in a.others if s != a.new), None)       # D2 de referência p/ o veredito

    sr = load_all(scenarios, "sem-ruido")
    lp = load_all(scenarios, "limpos")
    have_sr = [s for s in scenarios if any((s, p) in sr for p, _ in PROTOS)]
    have_lp = [s for s in scenarios if any((s, p) in lp for p, _ in PROTOS)]
    if a.ref not in have_sr or a.ref not in have_lp:
        raise SystemExit(f"sem cache do cenário de referência {a.ref}: rode class_cache.py --scenario {a.ref}")
    if a.new not in have_sr and a.new not in have_lp:
        raise SystemExit(f"sem cache do cenário novo {a.new}: rode class_cache.py --scenario {a.new}")

    pay = payload_tables(sr, have_sr)
    pay.to_csv(out / "payload_por_papel.csv", index=False)
    chk = checks(sr, have_sr, a.ref, base, a.new)
    chk.to_csv(out / "checagens.csv", index=False)
    scores = rank_scores(lp)
    scores.to_csv(out / "scores.csv", index=False)
    agr = rank_agreement(scores, a.ref, have_lp)
    agr.to_csv(out / "rank_agreement.csv", index=False)
    gaps = score_gaps(scores, a.ref, have_lp)
    gaps.to_csv(out / "score_gaps.csv", index=False)

    origem = []
    for fam, dd in (("sem-ruido", sr), ("limpos", lp)):
        for (sc, p), d in sorted(dd.items()):
            origem.append([fam, sc, p, fmt(int(d["meta"]["rows"])), fmt(len(d["sample"])), d["meta"]["path"]])
    config = dict(gerado_em_utc=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                  novo=a.new, referencia=a.ref, piso=a.floor, outros=a.others, cenarios=scenarios,
                  rank_cap=RANK_CAP, rank_seed=RANK_SEED,
                  caches={f"{fam}/{sc}/{p}": d["meta"] for fam, dd in (("sem-ruido", sr), ("limpos", lp))
                          for (sc, p), d in dd.items()})
    (out / "config.json").write_text(json.dumps(config, ensure_ascii=False, indent=1), encoding="utf-8")

    md = f"""# {a.new} × {a.ref}: o cenário novo fechou a diferença?

Gerado em {config['gerado_em_utc']} UTC por `processing/analyze_d2_variant.py`. Cenários: {', '.join(scenarios)}.
{'O ' + a.floor + ' é a réplica física: o par ' + a.ref + '×' + a.floor + ' dá o piso físico×físico.' if a.floor else ''}

## 1. Checagens dos ajustes

Valores medidos em `datasets-sem-ruido`. A última coluna compara o {a.new} com o {a.ref}
(tolerância: 2 % ou 0,5 unidade){' e, quando difere, diz se ficou mais perto que o ' + base if base else ''}.

{checks_md(chk, have_sr, a.new)}

## 2. Payload por classe, com o cabeçalho descontado

Cabeçalho por direção: 42 B (UDP, ICMP), 54 B (TCP) ou 66 B (TCP com timestamp); piso de 18 B
(UDP, ICMP) e 6 B (TCP). "Classe inteira" é a mediana sobre todos os fluxos rotulados; o segundo
recorte é só o tráfego que dá nome à classe. Se os dois recortes divergem, a mediana da classe
está caindo em fluxos auxiliares (ver a seção 3).

{payload_md(pay, have_sr)}

## 3. Volume e composição das classes

{volume_md(sr, have_sr, a.ref)}

{composition_md(pay, have_sr)}

## 4. Concordância do ranking de features com o {a.ref}

Score por feature = média de |2·AUC−1| e KS, ataque contra benigno, até {RANK_CAP} fluxos por classe,
em `datasets-limpos` (mesma definição da tabela de ranking do artigo). XRCE-DDS usa as 33
features que não são flags TCP.

{rank_md(agr, a.ref, have_lp)}

## 5. Onde o score ainda diverge do {a.ref}

As {15} maiores diferenças de score entre {a.new} e {a.ref} (features brutas).

{gaps_md(gaps, a.ref, base, a.new)}

## Arquivos e origem

`checagens.csv`, `payload_por_papel.csv`, `scores.csv`, `rank_agreement.csv`, `score_gaps.csv`, `config.json`.
Figuras (geradas por `processing/plot_d2_variant.py`): `fig-ranking.png`, `fig-ranking-payload.png`, `fig-payload.png`.
Comparação estatística por classe e por janela (`stat_compare.py`): pasta `estatistica/`.

{md_table(['Família', 'Cenário', 'Protocolo', 'Fluxos', 'Amostra', 'Arquivo'], origem)}

Limites: uma rodada por cenário; classes pequenas (MitM, RoguePublisher, DiscoveryFlood) têm
dezenas a poucas centenas de fluxos; o score é univariado e não treina classificador.
"""
    (out / "RESUMO.md").write_text(md, encoding="utf-8")
    print(f"escrito: {out}/RESUMO.md e CSVs", flush=True)


if __name__ == "__main__":
    main()
