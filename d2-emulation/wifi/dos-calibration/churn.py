# Quando aparecem, no XRCE, os anúncios do Agent de participantes de vida curta (fluxo 7400 com quadro de 190 B)?
import csv, collections, sys
for cen in ("D1", "D1-r2", "D2-wifi"):
    f = f"/root/analise/datasets-sem-ruido/{cen}/dataset-xrce.csv"
    atk = collections.defaultdict(set); mix = []; puro = 0
    with open(f, newline="") as fh:
        r = csv.reader(fh); h = next(r)
        kt, ka, kp, km, kn = h.index("bidirectional_first_seen_ms"), h.index("Attack_Type"), h.index("dst_port"), h.index("src2dst_min_ps"), h.index("bidirectional_packets")
        for row in r:
            t = int(float(row[kt])) // 10000
            if row[ka] != "Benign": atk[t].add(row[ka]); continue
            if row[kp] == "7400":
                if float(row[km]) < 200: mix.append((t, int(float(row[kn]))))
                else: puro += 1
    c = collections.Counter()
    for t, n in mix:
        s = set().union(*(atk.get(t + d, set()) for d in (-2, -1, 0, 1, 2)))
        c[",".join(sorted(s)) or "sem ataque (±20 s)"] += 1
    pk = collections.Counter(min(n, 20) for _, n in mix)
    horas = (max(t for t, _ in mix) - min(t for t, _ in mix)) / 360 if mix else 0
    print(f"\n{cen}: anúncios puros {puro}, com quadro de 190 B {len(mix)} (em {horas:.1f} h)")
    for k, v in c.most_common(8): print(f"   {v:6d}  {100*v/len(mix):5.1f} %  {k}")
    print("   pacotes por fluxo (20 = 20 ou mais):", dict(sorted(pk.items())))
