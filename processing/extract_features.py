#!/usr/bin/env python3
# =====================================================================
# pcap -> fluxos (features CICIDS-style) via nfstream.
#
# Ferramenta: nfstream 6.x (backend C/libpcap + nDPI). Escolhida porque o
# CICFlowMeter-Java precisa de JRE (ausente) e o cicflowmeter-py (scapy) é
# lento demais p/ o volume (72h, ~70M pacotes, scan/flood geram milhões de
# micro-fluxos). nfstream faz ~1M pacotes/min e extrai features bidirecionais
# + estatísticas (ps/piat, flags TCP) equivalentes em espírito às do CICIDS.
# MESMA ferramenta deve ser usada no pcap real e no espelho IoTZoo.
#
# Gera 1 CSV de fluxos por pcap (resumível: pula os já feitos). O join com as
# janelas de ataque é feito depois por label_flows.py (timestamp+IP).
#
# Uso:
#   extract_features.py --pcap-dir /mnt/capture/pcaps --out-dir d1-physical/flows
#   extract_features.py --pcaps a.pcap b.pcap --out-dir d1-physical/flows
# =====================================================================
import os, sys, glob, argparse, time

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap-dir", help="diretório com *.pcap")
    ap.add_argument("--pcaps", nargs="*", help="pcaps avulsos")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--glob", default="*.pcap")
    ap.add_argument("--active-timeout", type=int, default=120)   # = janela de 2 min
    ap.add_argument("--idle-timeout", type=int, default=15)
    args = ap.parse_args()

    from nfstream import NFStreamer  # import tardio (dep pesada)

    files = list(args.pcaps or [])
    if args.pcap_dir:
        files += sorted(glob.glob(os.path.join(args.pcap_dir, args.glob)))
    if not files:
        sys.exit("nenhum pcap encontrado")
    os.makedirs(args.out_dir, exist_ok=True)

    for f in files:
        base = os.path.basename(f).rsplit(".", 1)[0]
        out = os.path.join(args.out_dir, base + ".flows.csv")
        if os.path.exists(out) and os.path.getsize(out) > 0:
            print("pula (já existe):", out); continue
        t0 = time.time()
        s = NFStreamer(source=f, statistical_analysis=True,
                       idle_timeout=args.idle_timeout, active_timeout=args.active_timeout)
        n = s.to_csv(path=out, flows_per_file=0)  # 1 arquivo; n = nº de fluxos
        print("%-32s -> %-28s %8s fluxos  %.1fs" % (base, os.path.basename(out), n, time.time() - t0))

if __name__ == "__main__":
    main()
