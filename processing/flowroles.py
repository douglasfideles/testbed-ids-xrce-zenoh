#!/usr/bin/env python3
"""Papel de cada fluxo dentro da sua classe e tamanhos com o cabeçalho descontado.

Módulo comum de class_cache.py e analyze_d2_variant.py.

Por que existe: a mediana de uma classe pequena pode cair em fluxos AUXILIARES que só
compartilham a janela do ataque (ICMP do watchdog, resposta do broker ao atacante,
anúncio de descoberta do Agent), e não no tráfego que dá nome à classe. Foi o que
explicou os resíduos D1×D2 de 02/12/2026 (MitM 56×28, DiscoveryFlood Zenoh 56×40,
Benign XRCE 592×488). Separar por papel evita atribuir isso à emulação.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

SVC = {"xrce": (17, 8888), "zenoh": (6, 7447)}          # serviço: (protocolo IP, porta)
DISCOVERY_PORTS = (7400, 7446)                           # RTPS SPDP / scouting Zenoh
ATTACKER_OCTET = 102
BROKER_OCTET = 101
D1_BROKER_EXTRA = 110                                    # 2º IPv4 do Pi (só no físico)

ROLES = ["servico", "icmp", "dhcp", "descoberta-multicast", "multicast-outro",
         "broker->atacante", "atacante-outro", "outro"]

FLAGS = ("syn", "cwr", "ece", "urg", "ack", "psh", "rst", "fin")
META_COLS = ["src_ip", "dst_ip", "src_port", "dst_port", "protocol", "src_mac", "dst_mac",
             "bidirectional_first_seen_ms", "Attack_Type"]


def feature_columns(header: list[str]) -> list[str]:
    """As 57 features de fluxo, na mesma ordem de analyze_feature_importance.py."""
    durations = [c for c in header if c.endswith("_duration_ms")]
    flags = [c for c in header if any(c.endswith(f"_{f}_packets") for f in FLAGS)]
    volumes = [c for c in header if c.endswith(("_packets", "_bytes")) and c not in flags]
    sizes = [c for c in header if c.endswith(("_min_ps", "_mean_ps", "_stddev_ps", "_max_ps"))]
    piat = [c for c in header if c.endswith("_piat_ms")]
    cols = durations + volumes + sizes + piat + flags
    if len(cols) != 57 or len(set(cols)) != 57:
        raise ValueError(f"esperava 57 features de fluxo, achei {len(cols)}")
    return cols


def is_flag(col: str) -> bool:
    return any(col.endswith(f"_{f}_packets") for f in FLAGS)


def _octets(ip: pd.Series) -> tuple[np.ndarray, np.ndarray]:
    """(primeiro octeto, último octeto) de IPv4; -1 para IPv6 ou vazio."""
    s = ip.astype("string").fillna("")
    v4 = s.str.count(r"\.").eq(3).to_numpy()
    first = pd.to_numeric(s.str.split(".", n=1).str[0], errors="coerce").fillna(-1).to_numpy()
    last = pd.to_numeric(s.str.rsplit(".", n=1).str[-1], errors="coerce").fillna(-1).to_numpy()
    first = np.where(v4, first, -1).astype(int)
    last = np.where(v4, last, -1).astype(int)
    return first, last


def add_roles(df: pd.DataFrame, proto: str, scenario: str) -> pd.Series:
    """Série 'papel' (uma das ROLES) para cada fluxo. Prioridade na ordem dos np.select."""
    l4, port = SVC[proto]
    p = df["protocol"].to_numpy()
    sp = df["src_port"].to_numpy()
    dp = df["dst_port"].to_numpy()
    sf, sl = _octets(df["src_ip"])
    dfirst, dl = _octets(df["dst_ip"])
    brokers = [BROKER_OCTET] + ([D1_BROKER_EXTRA] if scenario.upper().startswith("D1") else [])
    src_broker = np.isin(sl, brokers)
    src_att = sl == ATTACKER_OCTET
    dst_att = dl == ATTACKER_OCTET
    mcast = ((dfirst >= 224) & (dfirst <= 239)) | (dl == 255)
    conds = [
        p == 1,
        (p == 17) & (np.isin(sp, (67, 68)) | np.isin(dp, (67, 68))),
        (p == l4) & ((sp == port) | (dp == port)),
        mcast & np.isin(dp, DISCOVERY_PORTS),
        mcast,
        src_broker & dst_att,
        src_att | dst_att,
    ]
    names = ["icmp", "dhcp", "servico", "descoberta-multicast", "multicast-outro",
             "broker->atacante", "atacante-outro"]
    return pd.Series(np.select(conds, names, default="outro"), index=df.index, name="papel")


def add_payload(df: pd.DataFrame) -> pd.DataFrame:
    """Colunas <dir>_{min,mean,max}_pl: tamanho com o cabeçalho descontado.

    Regra do trecho de 01/12 do artigo (analise_v2): cabeçalho por direção = 42 B em UDP e
    ICMP, 54 B em TCP, ou 66 B quando o menor quadro da direção já tem 66 B (opção de
    timestamp TCP); piso comum = o que o padding de 60 B esconde (18 B em UDP/ICMP, 6 B em
    TCP). Direção sem pacotes fica NaN.
    """
    out = df.copy()
    tcp = (df["protocol"] == 6).to_numpy()
    floor = np.where(tcp, 6.0, 18.0)
    for d in ("src2dst", "dst2src", "bidirectional"):
        mn = df[f"{d}_min_ps"].to_numpy(dtype=float)
        hdr = np.where(tcp, np.where(mn >= 66, 66.0, 54.0), 42.0)
        empty = df[f"{d}_packets"].to_numpy() == 0
        for stat in ("min", "mean", "max"):
            v = np.maximum(df[f"{d}_{stat}_ps"].to_numpy(dtype=float) - hdr, floor)
            out[f"{d}_{stat}_pl"] = np.where(empty, np.nan, v)
    return out


def payload_features(features: list[str]) -> dict[str, str]:
    """Mapa feature de tamanho bruta -> coluna com cabeçalho descontado (stddev não muda)."""
    m = {}
    for c in features:
        for stat in ("min", "mean", "max"):
            if c.endswith(f"_{stat}_ps"):
                m[c] = c[:-3] + "_pl"
    return m
