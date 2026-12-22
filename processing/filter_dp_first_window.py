#!/usr/bin/env python3
"""Filtro pré-declarado do NetSecBed XRCE: deixa só a 1ª janela de DiscoveryPoison.

Regra do PLANO-V6 (seção 2.7, "nsv6-xrce.env") e critério do PREREG ("DP = 70 B sem resposta, 1 janela"):
o físico só teve uma janela de DiscoveryPoison (a rodada dirigida run6-dp), e o emulado roda a sonda nas
12 janelas da campanha. O dataset entregue fica com a primeira. Na v5 isso foi feito à mão (06/12).

  filter_dp_first_window.py <dataset-xrce.csv> [--classe XRCE-DiscoveryPoison] [--gap-ms 150000]

O original é guardado ao lado como <nome>.todas-janelas-dp.csv (se ainda não existir) e o arquivo é
regravado sem as linhas de DiscoveryPoison das outras janelas. As demais linhas saem byte a byte iguais.
O <nome>.report.json ganha o campo "ajuste_pos". Só biblioteca padrão.
"""
import argparse, csv, hashlib, json, os, shutil, sys


def md5(p):
    h = hashlib.md5()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--classe", default="XRCE-DiscoveryPoison")
    ap.add_argument("--gap-ms", type=int, default=150000)
    a = ap.parse_args()
    src = a.csv
    bak = src[:-4] + ".todas-janelas-dp.csv"
    if os.path.exists(bak):
        sys.exit(f"ERRO: {bak} já existe (o filtro já foi aplicado?)")

    with open(src, "rb") as f:
        head = f.readline()
        cols = next(csv.reader([head.decode("utf-8")]))
        ic, it = cols.index("Attack_Type"), cols.index("bidirectional_first_seen_ms")
        ts = []
        n = 0
        for raw in f:
            n += 1
            if a.classe.encode() not in raw:
                continue
            row = next(csv.reader([raw.decode("utf-8")]))
            if len(row) != len(cols):
                sys.exit(f"ERRO: linha {n + 1} com {len(row)} colunas (esperado {len(cols)})")
            if row[ic] == a.classe:
                ts.append(int(float(row[it])))
    if not ts:
        sys.exit(f"ERRO: nenhum fluxo {a.classe}")
    ts.sort()
    corte, janelas = ts[-1], 1
    for x, y in zip(ts, ts[1:]):
        if y - x > a.gap_ms:
            if janelas == 1:
                corte = x
            janelas += 1
    if janelas == 1:
        print(f"{src}: {a.classe} já tem 1 janela ({len(ts)} fluxos); nada a fazer")
        return

    tmp = src + ".tmp-dp"
    fica = sai = 0
    with open(src, "rb") as f, open(tmp, "wb") as o:
        o.write(f.readline())
        for raw in f:
            if a.classe.encode() in raw:
                row = next(csv.reader([raw.decode("utf-8")]))
                if row[ic] == a.classe:
                    if int(float(row[it])) > corte:
                        sai += 1
                        continue
                    fica += 1
            o.write(raw)
    m0 = md5(src)
    shutil.move(src, bak)
    shutil.move(tmp, src)
    aj = dict(regra="PLANO-V6 2.7 / PREREG: só a 1ª janela de DiscoveryPoison", classe=a.classe, gap_ms=a.gap_ms,
              janelas_antes=janelas, fluxos_antes=len(ts), fluxos_depois=fica, removidos=sai, corte_first_seen_ms=corte,
              linhas_antes=n, linhas_depois=n - sai, md5_antes=m0, md5_depois=md5(src), original=os.path.basename(bak))
    rp = src[:-4] + ".report.json"
    if os.path.exists(rp):
        r = json.load(open(rp, encoding="utf-8"))
        r["ajuste_pos"] = aj
        json.dump(r, open(rp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(json.dumps(aj, ensure_ascii=False))


if __name__ == "__main__":
    main()
