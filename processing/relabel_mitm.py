#!/usr/bin/env python3
# =====================================================================
# Rerrotula o MitM num dataset JÁ ROTULADO (label_flows.py), sem reextrair fluxos.
#
# Por quê: o arpspoof é ARP (L2) e não gera fluxo IP próprio, mas o tráfego da
# vítima que ele desvia passa pelo atacante: o quadro chega ao ponto de captura
# com o MAC do ATACANTE e o IP da VÍTIMA. O label_flows.py só olhava o IP do
# atacante, então esses fluxos ficavam Benign.
#
# Regra: fluxo rotulado Benign, que NÃO tem o IP do atacante, em que um dos lados
# tem o MAC do atacante junto de um IP que PERTENCE A OUTRO HOST (o mesmo IP aparece
# no dataset com outro MAC unicast) -> Attack_Type=MitM, Label=Attack.
# A segunda condição tira o tráfego do próprio atacante com outro endereço de origem
# (DHCP com 0.0.0.0, IPv6 link-local, IGMP), que tem o MAC dele mas não é desvio:
# na 1ª versão da regra (só MAC), 236 dos 295 fluxos marcados no D1 XRCE eram isso.
# O endereço não especificado (0.0.0.0, ::) fica de fora pelo mesmo motivo: é a origem
# do DHCP/IGMP de qualquer host, então "aparece com outro MAC" sem pertencer a ninguém.
#
# MACs do atacante: --attacker-mac (repetível) ou, se ausente, deduzidos do próprio
# dataset (src_mac dos fluxos com src_ip == atacante; dst_mac dos com dst_ip ==
# atacante, exceto multicast/broadcast). Em D2/D3 cada fatia roda numa bridge
# própria e o contêiner do atacante pode ter MAC diferente por fatia: quando há a
# coluna `fatia`, o MAC vale só dentro da sua fatia.
#
# Limitação (declarar no texto): o nfstream grava o MAC do PRIMEIRO pacote do
# fluxo. Um fluxo aberto antes do spoof continua com o MAC verdadeiro e segue
# Benign. A classe MitM marca os fluxos ABERTOS sob desvio, não todo pacote desviado.
#
# Não sobrescreve a entrada. Uso:
#   relabel_mitm.py --in rotulado.csv --out rotulado.mitm.csv --attacker 192.168.0.102
#                   [--attacker-mac cc:e0:..] [--labels labels-xrce-3d.csv] [--report r.json]
# --labels (só D1, onde o tempo do fluxo é o tempo real): confere se os fluxos
# rerrotulados caem em janelas ATTACK-MitM e quantas janelas ficaram sem fluxo.
# =====================================================================
import argparse, bisect, collections, csv, datetime, json, time

UNSPEC = {"0.0.0.0", "::"}   # origem de DHCP/IGMP/DAD: vários hosts usam, não é IP de ninguém
TOL = 10.0   # s de folga nas bordas da janela (arpspoof leva alguns s p/ envenenar/curar)


def is_group(mac):
    """MAC multicast/broadcast (bit I/G do 1º octeto)."""
    try:
        return bool(int(mac.split(":")[0], 16) & 1)
    except ValueError:
        return True


def load_mitm_windows(path, tz_hours):
    tz = datetime.timezone(datetime.timedelta(hours=tz_hours))
    ep = lambda s: datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=tz).timestamp()
    wins = []
    for r in csv.DictReader(open(path)):
        if r["rotulo"].endswith("MitM"):
            wins.append((ep(r["inicio"]), ep(r["fim"])))
    wins.sort()
    return wins


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--attacker", required=True, help="IP do atacante neste dataset")
    ap.add_argument("--attacker-mac", action="append", help="repetível; default = deduzir")
    ap.add_argument("--labels", help="CSV de rótulos do orquestrador (confere janelas; só D1)")
    ap.add_argument("--label-tz-hours", type=float, default=-3.0)
    ap.add_argument("--report")
    a = ap.parse_args()
    rep_path = a.report or a.out.rsplit(".csv", 1)[0] + ".report.json"
    t0 = time.time()

    # ---- passo 1: MACs do atacante (por fatia, se houver) ----
    rd = csv.reader(open(a.inp, newline="")); hdr = next(rd)
    c = {n: i for i, n in enumerate(hdr)}
    SIP, DIP, SM, DM, AT, LB = (c[k] for k in ("src_ip", "dst_ip", "src_mac", "dst_mac",
                                               "Attack_Type", "Label"))
    FA = c.get("fatia")
    T0 = c.get("bidirectional_first_seen_ms")
    PK = c.get("bidirectional_packets")
    macs = collections.defaultdict(collections.Counter)      # fatia -> mac -> nº de fluxos
    ipmacs = collections.defaultdict(set)                    # (fatia, ip) -> MACs unicast vistos
    fixed = {m.lower() for m in a.attacker_mac} if a.attacker_mac else None
    for r in rd:
        fa = r[FA] if FA is not None else ""
        for ip, mac in ((r[SIP], r[SM]), (r[DIP], r[DM])):
            if is_group(mac):
                continue
            ipmacs[fa, ip].add(mac)
            if fixed is None and ip == a.attacker:
                macs[fa][mac] += 1
    amac = (lambda fa: fixed) if fixed is not None else (lambda fa: macs.get(fa, ()))

    def diverted(fa, ip, mac, am):
        """lado (ip, mac) com MAC do atacante e IP que pertence a outro host."""
        return (ip not in UNSPEC and mac in am
                and any(m not in am for m in ipmacs[fa, ip]))

    wins = load_mitm_windows(a.labels, a.label_tz_hours) if a.labels else None
    starts = [w[0] for w in wins] if wins else []
    hit = [0] * len(starts)

    # ---- passo 2: rerrotula ----
    n = 0
    before = collections.Counter(); after = collections.Counter()
    pairs = collections.Counter(); by_fatia = collections.Counter()
    pkts = 0; in_win = out_win = 0
    rd = csv.reader(open(a.inp, newline="")); next(rd)
    with open(a.out, "w", newline="") as fo:
        w = csv.writer(fo, lineterminator="\n")
        w.writerow(hdr)
        for r in rd:
            n += 1
            before[r[AT]] += 1
            if r[AT] == "Benign" and r[SIP] != a.attacker and r[DIP] != a.attacker:
                fa = r[FA] if FA is not None else ""
                am = amac(fa)
                if diverted(fa, r[SIP], r[SM], am) or diverted(fa, r[DIP], r[DM], am):
                    r[AT] = "MitM"; r[LB] = "Attack"
                    pairs["%s -> %s" % (r[SIP], r[DIP])] += 1
                    by_fatia[fa] += 1
                    if PK is not None:
                        pkts += int(r[PK])
                    if wins:
                        t = int(r[T0]) / 1000.0
                        i = bisect.bisect_right(starts, t + TOL) - 1
                        if i >= 0 and wins[i][0] - TOL <= t <= wins[i][1] + TOL:
                            in_win += 1; hit[i] += 1
                        else:
                            out_win += 1
            after[r[AT]] += 1
            w.writerow(r)

    changed = after["MitM"] - before["MitM"]
    rep = {
        "entrada": a.inp, "saida": a.out, "atacante": a.attacker,
        "macs_do_atacante": (sorted(fixed) if fixed is not None else
                             {k: dict(v) for k, v in sorted(macs.items())}),
        "fluxos": n, "rerrotulados_Benign_para_MitM": changed, "pacotes_nos_rerrotulados": pkts,
        "classes_antes": dict(before), "classes_depois": dict(after),
        "por_par_de_IPs": dict(pairs.most_common()),
        "por_fatia": dict(sorted(by_fatia.items(), key=lambda x: (len(x[0]), x[0]))),
        "segundos": round(time.time() - t0, 1),
    }
    if wins:
        rep["janelas_MitM"] = len(wins)
        rep["rerrotulados_dentro_de_janela_MitM"] = in_win
        rep["rerrotulados_fora_de_janela_MitM"] = out_win
        rep["janelas_MitM_sem_fluxo_rerrotulado"] = sum(1 for h in hit if h == 0)
    json.dump(rep, open(rep_path, "w"), indent=1, ensure_ascii=False)
    assert sum(before.values()) == sum(after.values()) == n
    assert all(before[k] == after[k] for k in before if k not in ("Benign", "MitM"))
    print("%s: %d fluxos, Benign->MitM %d (%d pacotes)%s em %.0fs" % (
        a.inp, n, changed, pkts,
        " | em janela %d, fora %d, janelas sem fluxo %d/%d" % (
            in_win, out_win, rep["janelas_MitM_sem_fluxo_rerrotulado"], len(wins)) if wins else "",
        time.time() - t0))


if __name__ == "__main__":
    main()
