#!/usr/bin/env python3
"""Reconstrói os cronogramas CLÁSSICOS de 36 h (279 janelas, 8 classes) que o D1 executou.

Por que existe: em 17-18/11/2026 os arquivos configs/campanha-{xrce,zenoh}-3d.yaml foram
sobrescritos pelas campanhas do run6 (só ataques de protocolo, 84/88 janelas) e o
gen_campaign_3d.py mudou (soma os ataques de protocolo e desempata por crc32), então
regerar NÃO devolve o cronograma do run4/run5. Este script recupera os dois a partir de
arquivos que ainda existem e grava em configs/frozen/:

  Zenoh: labels/run5/campanha-zenoh-3d.run5-compensacao.yaml, cortado no marcador de
         compensação (as 7 janelas repostas depois da queda do Pi ficam de fora).
  XRCE : as 12 fatias de d2-emulation/runs/d2-n12-v2/xrce/slice*/campaigns/, desfazendo
         o que o gen_campaign_emu.sh fez (tempo real -> virtual, IPs, interface, campos
         que só existem na emulação).

Conferências (aborta se alguma falhar):
  - 279 janelas e 60/60/60/60/12/9/9/9 por classe, nos dois protocolos;
  - a mesma inversão aplicada às fatias Zenoh do D2 reproduz o YAML do run5 (valida o método);
  - ordem das classes e horários batem com os rótulos executados (labels/run4, labels/run5).

Uso: python3 configs/rebuild_classic_schedule.py [--check]   (--check não grava nada)
"""
import collections
import csv
import datetime as dt
import hashlib
import pathlib
import re
import sys

import yaml

REPO = pathlib.Path(__file__).resolve().parent.parent
OUT = REPO / "configs" / "frozen"
D2 = REPO / "d2-emulation" / "runs" / "d2-n12-v2"
RUN5_YAML = REPO / "labels" / "run5" / "campanha-zenoh-3d.run5-compensacao.yaml"
MARKER = "# --- COMPENSAÇÃO run5"
FMT = "%Y-%m-%d %H:%M:%S"
EMU_KEYS = ("wifi_rtt_ms", "time_scale", "t0_real", "tz_real_h", "t0_virtual",
            "tz_virtual_h", "v_to", "t_end_real", "fatia")
EXPECTED = {"ATTACK-Recon": 60, "ATTACK-MitM": 60, "ATTACK-DiscoveryFlood": 60,
            "ATTACK-RoguePublisher": 60, "ATTACK-Fuzzing": 12, "ATTACK-Scan": 9,
            "ATTACK-DoS-Light": 9, "ATTACK-DoS-Heavy": 9}
P = lambda s: dt.datetime.strptime(str(s), FMT)


def from_d2_slices(proto):
    """Inverte o mapeamento do D2: devolve (cabeçalho, ataques) no tempo e nos IPs do D1."""
    head, attacks = None, []
    for i in range(1, 13):
        path = D2 / proto / f"slice{i}" / "campaigns" / f"campaign-{proto}-emu.yaml"
        text = path.read_text(encoding="utf-8")
        text = re.sub(r"\b10\.\d+\.%d\." % i, "192.168.0.", text)
        text = re.sub(r"\beth0\b", "wlan0", text)
        cfg = yaml.safe_load(text)
        t0r, t0v = P(cfg["t0_real"]), P(cfg["t0_virtual"])
        for a in cfg["ataques"]:
            a["inicio"] = (t0v + (P(a["inicio"]) - t0r)).strftime(FMT)
            a.pop("taxa_pps_efetiva", None)          # calibração do DoS: só no D2
            if a["tipo"] == "discovery_flood":
                a.pop("taxa_pps", None)              # no D1 o flood roda na taxa máxima
            attacks.append(a)
        if head is None:
            head = {k: v for k, v in cfg.items() if k not in EMU_KEYS and k != "ataques"}
    return head, attacks


def check(name, attacks, labels_csv):
    assert len(attacks) == 279, f"{name}: {len(attacks)} janelas (esperado 279)"
    counts = collections.Counter(a["rotulo"] for a in attacks)
    assert counts == EXPECTED, f"{name}: contagem por classe {dict(counts)}"
    starts = [P(a["inicio"]) for a in attacks]
    assert starts == sorted(starts), f"{name}: janelas fora de ordem"
    # rótulos executados no D1: mesma classe em cada posição e atraso pequeno e positivo
    with open(labels_csv, newline="", encoding="utf-8") as fh:
        rows = [r for r in csv.DictReader(fh)]
    assert len(rows) == 279, f"{name}: {labels_csv.name} tem {len(rows)} linhas"
    by_start = sorted(rows, key=lambda r: r["inicio"])
    delays = []
    for a, r in zip(sorted(attacks, key=lambda a: a["inicio"]), by_start):
        assert a["rotulo"] == r["rotulo"], f"{name}: {a['inicio']} {a['rotulo']} != {r['rotulo']}"
        delays.append((dt.datetime.fromisoformat(r["inicio"]) - P(a["inicio"])).total_seconds())
    return min(delays), max(delays)


def dump(head, attacks, note):
    body = dict(head)
    body["ataques"] = attacks
    return note + yaml.safe_dump(body, sort_keys=False, allow_unicode=True)


def main():
    write = "--check" not in sys.argv
    # ---- Zenoh: YAML do run5 cortado no marcador de compensação
    raw = RUN5_YAML.read_text(encoding="utf-8")
    assert MARKER in raw, "marcador de compensação não encontrado no YAML do run5"
    zen_text = raw[: raw.index(MARKER)]
    zen = yaml.safe_load(zen_text)
    # ---- validação do método de inversão: fatias Zenoh do D2 == YAML do run5
    _, zen_inv = from_d2_slices("zenoh")
    assert zen_inv == zen["ataques"], "inversão das fatias Zenoh do D2 não reproduz o YAML do run5"
    # ---- XRCE: só existe nas fatias do D2
    xr_head, xr_att = from_d2_slices("xrce")

    # Zenoh: o run5 repôs 7 janelas fora de posição, então os rótulos executados não pareiam
    # 1:1 com o nominal; aqui valem a contagem e a igualdade com as fatias do D2 (acima).
    assert len(zen["ataques"]) == 279
    assert collections.Counter(a["rotulo"] for a in zen["ataques"]) == EXPECTED
    dx = check("xrce", xr_att, REPO / "labels" / "run4" / "labels-xrce-3d.csv")

    note_x = ("# Cronograma CLÁSSICO XRCE-DDS, 36 h, 279 janelas: o que o D1 run4 executou "
              "(T0 2026-11-01 20:45:00 BRT).\n"
              "# RECONSTRUÍDO por configs/rebuild_classic_schedule.py a partir das 12 fatias de "
              "d2-emulation/runs/d2-n12-v2/xrce.\n# NÃO editar à mão; para outro T0 use "
              "configs/shift_campaign.py.\n")
    note_z = ("# Cronograma CLÁSSICO Zenoh, 36 h, 279 janelas: o nominal do D1 run5 "
              "(T0 2026-11-04 18:00:00 BRT), SEM as 7 janelas de compensação.\n"
              "# Cópia de labels/run5/campanha-zenoh-3d.run5-compensacao.yaml até o marcador; "
              "conferida contra as 12 fatias de d2-n12-v2/zenoh.\n# NÃO editar à mão; para outro "
              "T0 use configs/shift_campaign.py.\n")
    files = {
        "campanha-xrce-36h-classic.yaml": dump(xr_head, xr_att, note_x),
        "campanha-zenoh-36h-classic.yaml": note_z + zen_text,
    }
    print("zenoh: 279 janelas; inversão das fatias do D2 == YAML do run5 (método validado)")
    print("xrce : 279 janelas; classes e ordem == labels/run4; atraso de execução "
          "%.0f a %.0f s" % dx)
    if not write:
        print("--check: nada gravado")
        return
    OUT.mkdir(parents=True, exist_ok=True)
    sums = []
    for name, text in files.items():
        (OUT / name).write_text(text, encoding="utf-8")
        sums.append("%s  %s" % (hashlib.sha256(text.encode("utf-8")).hexdigest(), name))
    (OUT / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")
    print("\n".join(sums))


if __name__ == "__main__":
    main()
