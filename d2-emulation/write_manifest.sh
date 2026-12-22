#!/bin/bash
# Grava <base>/MANIFEST.json: o que é preciso para dizer, depois, com o que a rodada foi feita.
#   write_manifest.sh <base_dir> [cenario]      (cenario: D2-r2, D2-r3, D2-cal, ...)
# Chamado no fim do d2_full.sh; pode ser rodado à mão em rodadas antigas. Nunca falha a rodada:
# o que não der para coletar (Docker desligado etc.) entra como null.
BASE=${1:?base_dir}; SCEN=${2:-${SCENARIO:-}}
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(dirname "$HERE")
IMGS=""; NFS=""
if docker info >/dev/null 2>&1; then   # o atalho do Docker Desktop no WSL escreve o erro no stdout
    IMGS=$(docker image inspect --format '{{index .RepoTags 0}} {{.Id}} {{.Created}}' \
            d2/attacker d2/broker_xrce d2/node_xrce d2/node_zenohpico d2/node_zenoh d2/processing \
            eclipse/zenoh:1.10.1 nicolaka/netshoot:latest 2>/dev/null)
    NFS=$(timeout 120 docker run --rm d2/processing python -c 'import nfstream;print(nfstream.__version__)' 2>/dev/null | grep -E '^[0-9][0-9.]*$')
fi
DROPS=$(grep -rhs "dropped by kernel" "$BASE" --include='*.log' | awk '{s+=$1} END{print s+0}')
export BASE SCEN REPO IMGS NFS DROPS
python3 - > "$BASE/MANIFEST.json" <<'PYMANIFEST'
import os, sys, json, hashlib, subprocess, glob, datetime
B, R = os.environ["BASE"], os.environ["REPO"]
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest() if os.path.isfile(p) else None
def sh(c):
    try:
        return subprocess.run(c, shell=True, capture_output=True, text=True, timeout=30).stdout.strip() or None
    except Exception:
        return None
tl = os.path.join(B, "tempos.log")
tempos = dict(l.split(" ", 1) for l in open(tl).read().splitlines() if " " in l) if os.path.isfile(tl) else {}
knobs = ["BASE_CAMPAIGN", "BASE_CAMPAIGN_DIR", "ZENOH_UDP", "NODE_SYSCTLS", "BROKER_IP2", "NNODES",
         "SLICES_RUN", "SETUP_JOBS", "PROC_JOBS", "TIME_SCALE", "DFLOOD_PPS", "DOS_PPS_HEAVY",
         "DOS_PPS_LIGHT", "WIFI_RTT_MS", "CAP_BUF_KB"]
camps = sorted(glob.glob(os.path.join(B, "*", "slice*", "campaigns", "*.yaml")))
frozen = sorted(glob.glob(os.path.join(R, "configs", "frozen", "*.yaml")))
json.dump({
    "cenario": os.environ.get("SCEN") or None,
    "gerado_em_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
    "base_dir": B,
    "tempos": tempos,
    "git_commit": sh("git -C '%s' rev-parse --verify -q HEAD" % R),
    "git_sujo": bool(sh("git -C '%s' status --porcelain -uno" % R)),
    "variaveis": {k: os.environ[k] for k in knobs if k in os.environ},
    "cronogramas_congelados_sha256": {os.path.basename(p): sha(p) for p in frozen},
    "campanhas_por_fatia": {"arquivos": len(camps),
                            "janelas": sum(open(c, encoding="utf-8").read().count("\n- tipo:") for c in camps)},
    "imagens_docker": [dict(zip(("tag", "id", "criada"), l.split(" ", 2)))
                       for l in os.environ.get("IMGS", "").splitlines() if l],
    "nfstream": os.environ.get("NFS") or None,
    "tcpdump_descartes_kernel": int(os.environ.get("DROPS") or 0),
    "host": {"cpus": os.cpu_count(), "mem_total_MB": sh("free -m | awk 'NR==2{print $2}'"),
             "kernel": sh("uname -r")},
}, sys.stdout, indent=2, ensure_ascii=False)
PYMANIFEST
echo "manifesto: $BASE/MANIFEST.json"
