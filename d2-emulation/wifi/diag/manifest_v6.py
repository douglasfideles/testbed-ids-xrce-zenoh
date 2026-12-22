#!/usr/bin/env python3
"""Manifesto da rodada (v6, PLANO-V6 2.3 item 4c), chamado pelo wifi_finalize.sh no fim.

Grava <base>/MANIFEST-v6-<proto>.json com:
  host      hostname, kernel, CPU (modelo, nº), memória, hipervisor (systemd-detect-virt, lscpu,
            DMI sys_vendor/product_name), data;
  stall     resumo da sentinela de congelamento (stall.jsonl) no intervalo da rodada e por fatia
            (blocos, cobertura, máx., eventos >= 50 e >= 100 ms);
  fatias    ACCEPT e ACCEPT-v6.json de cada fatia das passagens (main, flood, recap, ...);
  codigo    md5 dos scripts do modelo (a lista do preflight.sh + os da v6);
  imagens   IDs das imagens Docker do cenário (se houver docker);
  wmediumd  binário e md5 (WMEDIUMD_BIN ou o do PATH), WMD_NL_RCVBUF, net.core.rmem_max;
  cenario   caminho, sha256 e o SCENARIO.env resolvido; sha256 do docs/v6/PREREG.md se existir;
  splice    os splice-*.json e o relatório do relabel_mitm desta finalização.
Só lê; nunca falha a rodada (erros viram campos "erro").

uso: manifest_v6.py <repo> <base> <proto> <cenario.env> [<stall.jsonl>]
"""
import calendar
import glob
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time

REPO, BASE, P, SCN = sys.argv[1:5]
STALL = sys.argv[5] if len(sys.argv) > 5 and sys.argv[5] else None

CODE = [
    "d2-emulation/wifi/topo_wifi.py", "d2-emulation/wifi/run_wifi.sh", "d2-emulation/wifi/accept_slice.sh",
    "d2-emulation/wifi/d2_wifi_full.sh", "d2-emulation/wifi/wifi_round.sh", "d2-emulation/wifi/wifi_finalize.sh",
    "d2-emulation/wifi/recap_extra.sh", "d2-emulation/wifi/post_compact.sh", "d2-emulation/wifi/reextract_split.sh",
    "d2-emulation/wifi/sentinel_stall.sh", "d2-emulation/wifi/preflight.sh", "d2-emulation/wifi/dhcp_router.py",
    "d2-emulation/wifi/discpoison_prober.py", "d2-emulation/wifi/wifi_cleanup.sh", "d2-emulation/wifi/wifi_cleanup_all.sh",
    "d2-emulation/wifi/wifi_guard.sh", "d2-emulation/wifi/diag/stall.py", "d2-emulation/wifi/diag/silence2.py",
    "d2-emulation/wifi/diag/accept_v6.py", "d2-emulation/wifi/diag/manifest_v6.py",
    "d2-emulation/images/attacker/orchestrator_emu.py", "d2-emulation/images/attacker/Dockerfile.v6",
    "d2-emulation/gen_campaign_emu.sh", "d2-emulation/process_emu.sh", "d2-emulation/merge_slices.py",
    "d2-emulation/wifi/v4/linode/concat_recap.py",
    "processing/label_flows.py", "processing/splice_windows.py", "processing/clean_dataset.py",
    "processing/relabel_mitm.py", "processing/fix_flood_labels.py", "processing/split_pcap_windows.py",
    "processing/pad_frames.py", "processing/extract_features.py", "processing/rescale_time.py",
    "processing/verify_v6.py",
]


def sh(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=60).stdout.strip()
    except Exception as e:  # noqa: BLE001
        return "erro: %s" % e


def md5(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def rd(path):
    try:
        return open(path, encoding="utf-8", errors="replace").read().strip()
    except OSError:
        return None


M = {"gerado_utc": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()), "base": BASE, "proto": P}

# ---------------- host ----------------
cpu = None
for ln in (rd("/proc/cpuinfo") or "").splitlines():
    if ln.startswith("model name"):
        cpu = ln.split(":", 1)[1].strip()
        break
mem = None
m = re.search(r"MemTotal:\s+(\d+)", rd("/proc/meminfo") or "")
if m:
    mem = round(int(m.group(1)) / 1024 / 1024, 1)
lscpu = sh("lscpu 2>/dev/null")
hv = re.search(r"Hypervisor vendor:\s*(.+)", lscpu)
M["host"] = dict(
    hostname=socket.gethostname(), kernel=platform.release(), versao_kernel=platform.version(),
    cpu=cpu, ncpu=os.cpu_count(), mem_gb=mem,
    hipervisor=dict(systemd_detect_virt=sh("systemd-detect-virt 2>/dev/null"),
                    lscpu_vendor=hv.group(1).strip() if hv else None,
                    dmi_sys_vendor=rd("/sys/class/dmi/id/sys_vendor"),
                    dmi_product=rd("/sys/class/dmi/id/product_name")),
    rmem_max=rd("/proc/sys/net/core/rmem_max"),
    uptime_s=(rd("/proc/uptime") or "0").split()[0],
)

# ---------------- fatias (todas as passagens) ----------------
fatias = []
intervalos = []
for st in sorted(glob.glob(os.path.join(BASE, "*", P, "slice*", "state.json")) +
                 glob.glob(os.path.join(BASE, "*", P, "state.json"))):
    R = os.path.dirname(st)
    item = dict(dir=os.path.relpath(R, BASE), accept=rd(os.path.join(R, "ACCEPT")))
    try:
        item["accept_v6"] = json.load(open(os.path.join(R, "ACCEPT-v6.json"), encoding="utf-8"))
    except Exception:  # noqa: BLE001
        item["accept_v6"] = None
    camp = os.path.join(R, "capture", "%s.campaign.yaml" % P)
    kv = {}
    for ln in (rd(camp) or "").splitlines():
        mm = re.match(r"^(t0_real|t_end_real):\s*'?\"?([0-9-]+[ T][0-9:]+)", ln)
        if mm:
            kv[mm.group(1)] = mm.group(2).replace("T", " ")
    if "t0_real" in kv and "t_end_real" in kv:
        a = calendar.timegm(time.strptime(kv["t0_real"], "%Y-%m-%d %H:%M:%S"))
        b = calendar.timegm(time.strptime(kv["t_end_real"], "%Y-%m-%d %H:%M:%S"))
        item["intervalo_utc"] = [kv["t0_real"], kv["t_end_real"]]
        intervalos.append((a, b, item))
    fatias.append(item)
M["fatias"] = fatias

# ---------------- sentinela de congelamento ----------------
if STALL is None:
    d = BASE
    while d and d != "/":
        if os.path.isfile(os.path.join(d, "stall.jsonl")):
            STALL = os.path.join(d, "stall.jsonl")
            break
        d = os.path.dirname(d)
if STALL and os.path.isfile(STALL):
    blocos = []
    for ln in open(STALL, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        if "t0" in r and "t1" in r:
            blocos.append(r)

    def resumo(a, b):
        cob = 0.0
        ev = []
        n = 0
        for r in blocos:
            o = min(r["t1"], b) - max(r["t0"], a)
            if o <= 0:
                continue
            n += 1
            cob += o
            ev += [ms for t, ms in r.get("ev", []) if a <= t <= b]
        h = max((b - a) / 3600, 1e-9)
        return dict(blocos=n, cobertura=round(cob / max(b - a, 1e-9), 3), max_ev_ms=max(ev) if ev else 0,
                    ge50=sum(1 for x in ev if x >= 50), ge100=sum(1 for x in ev if x >= 100),
                    ge50_por_h=round(sum(1 for x in ev if x >= 50) / h, 2))

    S = dict(arquivo=STALL, md5=md5(STALL), blocos_total=len(blocos))
    if blocos:
        S["max_ms_total"] = max(r.get("max_ms", 0) for r in blocos)
        S["periodo_utc"] = [time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(min(r["t0"] for r in blocos))),
                            time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(max(r["t1"] for r in blocos)))]
    if intervalos:
        a = min(x[0] for x in intervalos)
        b = max(x[1] for x in intervalos)
        S["rodada"] = resumo(a, b)
        S["por_fatia"] = {x[2]["dir"]: resumo(x[0], x[1]) for x in intervalos}
    M["stall"] = S
else:
    M["stall"] = dict(arquivo=None, aviso="sem stall.jsonl (sentinela não rodou)")

# ---------------- código ----------------
cod = {}
for rel in CODE:
    f = os.path.join(REPO, rel)
    cod[rel] = md5(f) if os.path.isfile(f) else None
M["codigo"] = cod

# ---------------- cenário e PREREG ----------------
env = {}
for ln in (rd(SCN) or "").splitlines():
    mm = re.match(r"^\s*([A-Z_][A-Z0-9_]*)=(.*)$", ln)
    if mm:
        env[mm.group(1)] = mm.group(2)
M["cenario"] = dict(arquivo=SCN, sha256=sha256(SCN) if os.path.isfile(SCN) else None,
                    scenario_env=rd(os.path.join(BASE, "SCENARIO.env")))
pre = os.path.join(REPO, "docs", "v6", "PREREG.md")
M["prereg_sha256"] = sha256(pre) if os.path.isfile(pre) else None

# ---------------- wmediumd ----------------
wbin = os.environ.get("WMEDIUMD_BIN") or shutil.which("wmediumd")
M["wmediumd"] = dict(bin=wbin, md5=md5(wbin) if wbin and os.path.isfile(wbin) else None,
                     WMD_NL_RCVBUF=os.environ.get("WMD_NL_RCVBUF"))

# ---------------- imagens ----------------
imgs = ["d2/broker_%s_wifi" % P, "d2/node_xrce" if P == "xrce" else "d2/node_zenohpico",
        os.environ.get("ATTACKER_IMAGE") or env.get("ATTACKER_IMAGE") or "d2/attacker",
        "d2/processing", "d2/analysis"]
if P == "zenoh":
    imgs.append("eclipse/zenoh:1.10.1")
if shutil.which("docker"):
    M["imagens"] = {im: sh("docker image inspect --format '{{.Id}}' %s 2>/dev/null" % im) or None for im in imgs}
else:
    M["imagens"] = {im: "sem docker neste host" for im in imgs}

# ---------------- splice e relabel ----------------
W = os.path.join(BASE, "work")
sp = {}
for f in sorted(glob.glob(os.path.join(W, "splice-%s-*.json" % P))):
    try:
        r = json.load(open(f, encoding="utf-8"))
        sp[os.path.basename(f)] = {k: r.get(k) for k in ("tipo", "rotulo", "janelas", "removidos", "inseridos",
                                                         "total_saida", "recaptura")}
    except Exception as e:  # noqa: BLE001
        sp[os.path.basename(f)] = dict(erro=str(e))
M["splice"] = sp
try:
    r = json.load(open(os.path.join(W, "orig-%s.mitm.report.json" % P), encoding="utf-8"))
    M["relabel_mitm"] = {k: r.get(k) for k in ("fluxos", "rerrotulados_Benign_para_MitM", "macs_do_atacante")}
except Exception:  # noqa: BLE001
    M["relabel_mitm"] = None

out = os.path.join(BASE, "MANIFEST-v6-%s.json" % P)
with open(out + ".tmp", "w", encoding="utf-8") as f:
    json.dump(M, f, ensure_ascii=False, indent=1)
os.replace(out + ".tmp", out)
st = M.get("stall", {}).get("rodada") or {}
print("MANIFESTO %s host=%s kernel=%s hv=%s stall(rodada)=max%sms/ge100:%s" % (
    out, M["host"]["hostname"], M["host"]["kernel"],
    M["host"]["hipervisor"]["lscpu_vendor"] or M["host"]["hipervisor"]["systemd_detect_virt"],
    st.get("max_ev_ms", "?"), st.get("ge100", "?")))
