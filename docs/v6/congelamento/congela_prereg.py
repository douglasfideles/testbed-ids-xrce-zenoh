#!/usr/bin/env python3
"""Regrava docs/v6/PREREG.md como CONGELADO (PREREG 8.3, passo 9).

Uso (na raiz do repositório):  python3 docs/v6/congelamento/congela_prereg.py <carimbo-UTC>

- guarda a versão anterior em docs/v6/PREREG.md.pre-congelamento (só na 1ª execução);
- troca o cabeçalho e a §0, insere a §0A (valores finais, que prevalece sobre o texto anterior ao portão);
- atualiza os trechos que a §8.3 item 9 lista (§2, §3 P7, §6, §7, §8.3, §9 (a), §10 item 1, §11 JSON);
- refaz o Apêndice A com o md5 atual de cada arquivo listado;
- recalcula a última linha (SHA-256 de head -n -1) e o PREREG.md.sha256.
Cada troca é exata e confere que o trecho de origem existe uma única vez; se algo não casar, aborta sem gravar.
"""
import hashlib, json, os, re, subprocess, sys

RAIZ = os.getcwd()
P = "docs/v6/PREREG.md"
CARIMBO = sys.argv[1]


def md5(p):
    return hashlib.md5(open(p, "rb").read()).hexdigest()


def sha256(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


bak = P + ".pre-congelamento"
if not os.path.exists(bak):
    open(bak, "wb").write(open(P, "rb").read())
t = open(bak, encoding="utf-8").read()   # sempre parte da versão anterior: o script é idempotente
linhas = t.split("\n")


def troca(ini, fim_excl, novo):
    """Troca o bloco que começa na linha que inicia com `ini` e vai até a linha que inicia com `fim_excl`."""
    global t
    i = [k for k, l in enumerate(t.split("\n")) if l.startswith(ini)]
    assert len(i) == 1, (ini, len(i))
    L = t.split("\n")
    j = [k for k in range(i[0] + 1, len(L)) if L[k].startswith(fim_excl)]
    assert j, fim_excl
    t = "\n".join(L[:i[0]] + novo.rstrip("\n").split("\n") + [""] + L[j[0]:])


def sub(velho, novo):
    global t
    assert t.count(velho) == 1, (velho[:70], t.count(velho))
    t = t.replace(velho, novo)


def linha(prefixo, nova):
    """Substitui a única linha que começa com `prefixo`."""
    global t
    L = t.split("\n")
    i = [k for k, l in enumerate(L) if l.startswith(prefixo)]
    assert len(i) == 1, (prefixo, len(i))
    L[i[0]] = nova
    t = "\n".join(L)


CEN = ["d2v6-xrce.env", "d3v6-xrce.env", "d2v6-zenoh.env", "d3v6-zenoh.env", "nsv6-xrce.env", "nsv6-zenoh.env"]
CD = "d2-emulation/wifi/scenarios/v6/"
cen_md5 = {c: (md5(CD + c + ".orig-v6fase2"), md5(CD + c)) for c in CEN}
COD = [("d2-emulation/gen_campaign_emu.sh", "B5: `SCAN_MAX_RATE` (teto do Scan)"),
       ("d2-emulation/images/attacker/orchestrator_emu.py", "B6: laço do `hping3` no ritmo pedido (`_hping_paced`)"),
       ("d2-emulation/wifi/topo_wifi.py", "B7: `BROKER_LISTEN_TCP=1`, listener \"hold\" em 22 e 8080"),
       ("d2-emulation/wifi/preflight.sh", "B12 (a): `rmem_max` e traços conferidos no preflight"),
       ("processing/verify_v6.py", "B11 (faixa do DoS Zenoh só pela ref-cal) + lista `limites`"),
       ("d2-emulation/wifi/diag/accept_v6.py", "B10 item 17: cauda da sentinela vira aviso")]
cod_md5 = {f: (md5(f + ".orig-v6fase2"), md5(f)) for f, _ in COD}
assert cod_md5["d2-emulation/wifi/topo_wifi.py"][1] == "3290f7089a04af4eeeb66f6d130a3337"

# ---------------------------------------------------------------- cabeçalho + §0 + §0A
cab = f"""# PREREG da v6: CONGELADO em 11/12/2026

**Estado: CONGELADO. As 6 rodadas estão prontas para captura (preflight 12 de 12 PRONTO, impressão digital `125fede4af55`).**

Congelado em {CARIMBO}. Papel: congelamento (PLANO-V6 §2.7, Fase 3). A partir daqui **nenhum parâmetro muda**: cenários, código, imagens e critérios são os desta página. Mudar qualquer um deles depois deste ponto exige um PREREG novo e invalida as rodadas já capturadas com o antigo.

**Como ler a versão congelada.** Este arquivo guarda duas camadas:
1. **O que vale:** a §0 (quadro), a **§0A (valores finais)**, a §8 (decisões do portão), a §8A (limites), a §9 (aceite), a §10 (avaliação) e o bloco `json criterios-v6` da §11, que é o único trecho lido pelo `processing/verify_v6.py`. O bloco sai com **`"congelado": true`**.
2. **O registro de como se chegou aqui:** a §3 (pilotos P0–P7), as tabelas da §6 e da §7 (estado de antes da fase 2) e a §8.4 (tabela de pendências de antes do portão) ficam como foram escritas. Onde esse registro ainda descrever algo como "PENDENTE", "reprova", "não aplicado" ou "falta", **prevalece a §0A**: o item foi fechado por uma decisão da §8 ou pela refação R1–R4 (`pilotos/P7-vultr.md`, seção "Resultado da refação").

Nada foi capturado antes deste congelamento (nenhuma rodada de 3 h; só pilotos curtos). O **D1-r2 não foi lido** por nenhum piloto, por nenhuma calibração e por nenhuma etapa desta página. Nada foi para o git nem para o Drive. A versão anterior, não congelada, está em `docs/v6/PREREG.md.pre-congelamento` (SHA-256 `{sha256(bak)}`). O SHA-256 desta versão é o que entra no manifesto de cada rodada (`manifest_v6.py` lê `docs/v6/PREREG.md`).

---

## 0. Quadro: rodadas, host e estado

| Rodada (cenário) | Host (S2) | P por lote | Pronta? | Como os bloqueios fecharam (§8 e §0A) |
|---|---|---|---|---|
| D2-wifi-v6 Zenoh (`d2v6-zenoh.env`) | Vultr | 6 | **SIM** | B1, B2 (0,95 ms; L1, L2), B3 (opção C; L5, L6), B4 (cabo; L7), B5 (2790), B7 (hold), B9 (150000) |
| D3-wifi-v6 Zenoh (`d3v6-zenoh.env`) | Vultr | 4 | **SIM** | os mesmos do D2 Zenoh |
| NetSecBed-wifi-v6 Zenoh (`nsv6-zenoh.env`) | Vultr | 4 | **SIM** | B1, B2, B8 (taxas p5b, cabo, 2º IP 110; L10) |
| NetSecBed-wifi-v6 XRCE (`nsv6-xrce.env`) | Vultr | 4 | **SIM** | B1, B2, B8 (cabo; L8, L9) |
| D2-wifi-v6 XRCE (`d2v6-xrce.env`) | OVH | 4 | **SIM** | B2 (3,65 ms; L3), B4 (`DF_DOWNLINK=3400,500,15`; L7), B5 (2710), B6 (laço), B7 (hold), B9 |
| D3-wifi-v6 XRCE (`d3v6-xrce.env`) | OVH | 3 | **SIM** | os mesmos do D2 XRCE |

A Linode fica como host de **análise** (o hipervisor dela congela 100–500 ms; decisão do Douglas de 10/12, §2) e não captura.

---

## 0A. Congelamento: valores finais (prevalece sobre o texto anterior ao portão)

### 0A.1 O que foi feito entre o portão e o congelamento (refação R1–R4, 11/12 20:20–21:10 UTC)

Relatório completo: `pilotos/P7-vultr.md`, seção "Resultado da refação". Os critérios de cada item foram escritos antes da execução.

| Item | O que mediu | Resultado | Decisão |
|---|---|---|---|
| **R1** (B7) | listener "hold" nas portas 22 e 8080 dos brokers emulados (lê até o outro lado fechar; não manda FIN) | aplicado no `topo_wifi.py` (`3290f708…`), igual nos 4 lugares | **aplicado** |
| **R2** Vultr | Scan Zenoh pelo gerador, `SCAN_MAX_RATE=2790` | 310.337 fluxos por janela (1,0001× o D1-cal); UDP 7447:7446 31:31; portas 22, 8080 e 7447 com 100 % 3×1 e 0 FIN do broker | **passa** |
| **R2** OVH | Scan XRCE, `SCAN_MAX_RATE=2710`, portas 22 e 8080 | 100 % 3×1, 0 FIN; 239.962,5 TCP por janela (0,960× pela referência por fluxos, 0,973× pela referência por sondas no pcap) | **passa** |
| **R3** Linode | reconexões do XRCE no D1-cal, medidas no pcap nas 42 janelas de DiscoveryFlood do treino | **27,95 por janela** (mediana 28; desvio 2,46; 22–33) | referência secundária do R4 |
| **R4** OVH | `DF_DOWNLINK` do XRCE com o broker no cabo: 2700, 3200, 3400 | razão primária (anúncios curtos por nó ÷ 18,42) e secundária (reconexões no pcap ÷ 27,95): 2700 → 1,149 e 1,127; 3200 → 1,032 e 1,020; **3400 → 0,986 e 0,966** | **`DF_DOWNLINK=3400,500,15`** (regra escrita antes: OVH decide; entre os que passam [0,90; 1,10] nos dois, a primária mais perto de 1,00) |

Antes disso, na Fase 2: `pilotos/P7-ovh.md` confirmou na OVH o laço novo do `hping3` (B6: 1.769 pps para o alvo de 1.770; antes 2.046) e o teto do Scan do XRCE (B5).

### 0A.2 Decisões tomadas no congelamento, onde o portão deixou em aberto (Claude, 11/12; §8.3 itens 2 e 6)

O Douglas autorizou destravar a v6 em 11/12 à noite ("destravar a v6 com as correções"). As escolhas abaixo foram feitas por mim, sem ler o D1-r2 e sem classificador, e ficam registradas aqui para revisão:

1. **`PROTO_EGRESS_RATES` do `nsv6-zenoh` = taxas do `nsv6-zenoh-p5b.env`** (`proto_fuzzer` 3163, `attack_memory` 1271, `attack_fragbomb` 76300, `attack_keepalive` 4509, `attack_sequence` 3677, `attack_timestamp` 2299 kbit). É a variante pilotada (P5) mais próxima do D1-cal. O Memory segue como limite L10.
2. **`FLOOD_RTT_MS=0.95` nos dois `nsv6-*`.** No Zenoh é o `WIFI_RTT_MS` do protocolo (B2). No XRCE o P5 mostrou que este parâmetro não é a alavanca do UdpDos; 0,95 é a variante pilotada mais próxima, e o UdpDos segue como limite L8.
3. **Scan em ritmo fixo:** `SCAN_MIN_RATE = SCAN_MAX_RATE = 2710,2790` nos quatro cenários clássicos (XRCE usa 2710, Zenoh 2790), como nos pilotos R2.
4. **`BROKER_LISTEN_TCP=1` só nos quatro cenários clássicos.** As campanhas do NetSecBed não têm Scan.
5. **B10 item 19:** o critério (c) do aceite por fatia fica com a amostragem do socket pela sentinela, que é o que o código faz e o que os pilotos usaram.
6. **Como a rodada trata uma linha que é limite (§8.3 item 2):** campo aditivo `limites` no JSON da §11. O `verify_v6.py` marca **"LIMITE Ln"** em vez de "REPROVOU" só nas linhas que casam com um item da lista (perfil, protocolo e expressão). Uma linha reprovada que não casa com nenhum limite continua "REPROVOU". O relatório conta os limites à parte; `vale_como_aceite` continua exigindo 0 reprovação e 0 não avaliada. L4 e L11 são limites de texto (sem linha no verify).

### 0A.3 Cenários congelados (`d2-emulation/wifi/scenarios/v6/`)

Gravados por `docs/v6/congelamento/congela_cenarios.py`; originais em `<cenário>.env.orig-v6fase2`. Nenhum marcador `<Pn>` sobra. md5 iguais no WSL, na Linode, na Vultr e na OVH.

| Cenário | md5 de antes | md5 congelado |
|---|---|---|
""" + "".join(f"| `{c}` | `{cen_md5[c][0]}` | `{cen_md5[c][1]}` |\n" for c in CEN) + """
| Parâmetro | `d2v6`/`d3v6-xrce` | `d2v6`/`d3v6-zenoh` | `nsv6-xrce` | `nsv6-zenoh` |
|---|---|---|---|---|
| `WIFI_RTT_MS` | 3.65 | 0.95 | 3.65 | 0.95 |
| `WMD_NL_RCVBUF` | 262144 | 262144 | 262144 | 262144 |
| `BROKER_WIRED` | 1 | 1 | 1 | 1 |
| `BROKER_IP2_OCT` | 110 | 110 | 110 | 110 |
| `ZENOH_UDP` | 0 | 0 | 0 | 1 |
| `BROKER_LISTEN_TCP` | 1 | 1 | ausente | ausente |
| `SCAN_MIN_RATE` = `SCAN_MAX_RATE` | 2710,2790 | 2710,2790 | — | — |
| `DF_DOWNLINK` | **3400,500,15** | 2700,500,15 | — | — |
| `DOS_PPS_HEAVY` / `DOS_PPS_LIGHT` | 1770 / 476 | 1797 / 477 | — | — |
| `FLOOD_ROTULOS` / `SPLICE_SPECS` | vazios (DoS in-band) | vazios (opção C, in-band) | UdpDos na inundação | FragBomb, Keepalive, Sequence e Timestamp na inundação |
| `PROTO_EGRESS_RATES` | — | — | `attack_udp_dos` 3729 kbit | taxas p5b (0A.2 item 1) |
| `FLOOD_RTT_MS` | — | — | 0.95 | 0.95 |
| `DISCPOISON_NO_RESPONDER` | — | — | 1 | — |
| `SIL_VOLTA_MIN_N` (aceite) | 3 | 3 | 3 | 3 |

### 0A.4 Código, imagem e hosts

Seis arquivos mudaram na fase 2 (aditivo; o anterior está em `<arquivo>.orig-v6fase2`). md5 iguais no WSL, na Linode, na Vultr e na OVH.

| Arquivo | Mudança | md5 de antes | md5 congelado |
|---|---|---|---|
""" + "".join(f"| `{f}` | {d} | `{cod_md5[f][0]}` | `{cod_md5[f][1]}` |\n" for f, d in COD) + """
O `topo_wifi.py` passou ainda por um estado intermediário (`8a8700bb710c67ba168d028270ffbbfa`, listener que fechava com FIN; guardado em `topo_wifi.py.orig-v6fase2-p7hold`).

- **Impressão digital do código** (29 arquivos do `preflight.sh`): **`125fede4af55`**, igual na Vultr, na OVH e no WSL (antes da fase 2: `d9359d5e5145`).
- **Imagem `d2/attacker:v6`** (orquestrador `fded2d8c…` dentro): `sha256:29f2d226426be460b43726aff716fd9d7d0546689146e1726b4e551ca1ab9885`, igual na Linode, na Vultr e na OVH. As outras imagens não mudaram (§7).
- **Preflight com `PREFLIGHT_CONGELADO=1`:** **12 de 12 PRONTO** (6 cenários × Vultr e OVH). Saídas em `docs/v6/provisionamento/preflight-congelado/{vultr,ovh}/`.
- **Vultr:** kernel 6.8.0-151, `net.core.rmem_max=16777216` **só em tempo de execução** (conferir antes de cada lote; some no reboot), 211 GB livres. **OVH:** kernel 6.8.0-106 (**não reiniciar** até o fim da v6; o próximo boot traria o 6.8.0-155), `rmem_max` persistente, 79 GB livres.
- **Referências:** `docs/v6/janelas-calibracao.csv` md5 `c7a7cf8967cf5228325b37bd31ac34d7`, SHA-256 `93cf0cb4e0cbe43c88db92be9ec78d34cabe47442746f0c2809205963fc6f6eb`. Métrica do XRCE (B13): `research/contexto-temporal/dos-scan/RECOMENDACAO.md` SHA-256 `5caf981ecff8433746828034a1b204d967631c8816b77c9bb81e611e75a8d09f`; módulo `mods/ds_taxa_so_origem.py` SHA-256 `8cd8c9f9cbec2ee13fd534b25500906fdeda3fcd991be5274fed17881b819e32`.

### 0A.5 Limites lidos pelo verify (lista `limites` do JSON da §11; texto de cada um na §8A)

| Limite | Perfis | Protocolo | Linhas do relatório que viram "LIMITE" |
|---|---|---|---|
| L1 | D2, D3 | Zenoh | RTT do Scan: p10 e p50 |
| L2 | D2, D3 | Zenoh | RTT do RoguePublisher: p10 e p50 |
| L3 | D2, D3 | XRCE | RTT do Scan: p10 |
| L5 | D2, D3 | Zenoh | DoS-Heavy: SYN-ACK retransmitido; fluxos com mais de 3 pacotes |
| L6 | D2, D3 | Zenoh | SYN→RST: p90 do Heavy e do Light, p50 do Heavy |
| L7 | D2, D3 | XRCE e Zenoh | DiscoveryFlood: caudas por fluxo longo; mediana de pacotes da cauda |
| L8 | NetSecBed | XRCE | UdpDos: pacotes e fluxos por janela |
| L9 | NetSecBed | XRCE | EntityFlood: pacotes por janela |
| L10 | NetSecBed | Zenoh | Memory: pacotes por janela |

L4 e L11 não têm linha no verify e ficam só no texto do artigo (§8A).

### 0A.6 Lançamento (Fase 4)

Base `/root/runs/v6` em cada host; `wifi_round.sh <cenário> <base>`; `MAX_TRIES=2`; sentinela `sentinel_stall.sh`.

- **Vultr:** `d2v6-zenoh` (P = 6) → `d3v6-zenoh` (P = 4) → `nsv6-zenoh` (P = 4) → `nsv6-xrce` (P = 4).
- **OVH:** `d2v6-xrce` (P = 4) → `d3v6-xrce` (P = 3).

Depois de cada rodada: aceite por fatia, `wifi_finalize.sh`, `clean_dataset.py` e `verify_v6.py` com `--rtt-csv`. A avaliação com o D1-r2 (cego) só abre **uma vez**, depois do aceite das seis rodadas (§10). Nada vai para o Drive nem para o git.

---
"""
troca("# PREREG da v6", "## 1. Como ler este arquivo", cab)

# ---------------------------------------------------------------- §2
linha("Desvios do plano feitos pelos operadores e ainda **sem aval**",
      "Desvios do plano feitos pelos operadores, **todos decididos no portão de 11/12** (§8): gap de 150000 ms na lista de calibração, quando o §3.6 pede 60000 no clássico (B9, aprovado; §8.2); leitura do silêncio do P0 da Vultr só no intervalo útil (B1); fonte do critério (c) do aceite por fatia = amostragem do socket em vez da linha de log do wmediumd (B10 item 19; mantida, §0A.2 item 5).")

# ---------------------------------------------------------------- §3 P7
sub("**A escolha final 3400 × 3200 é do Douglas.** O piloto de confirmação **na OVH**, que a própria B4 exige, **ainda não foi feito**; a recalibração aqui é na Vultr.",
    "A recalibração aqui é na Vultr. **Atualização do congelamento:** o piloto na OVH (R4) foi feito e a regra escrita antes escolheu **3400,500,15** (§0A.1); a referência do pcap passou a ser 27,95 reconexões por janela, medida no D1-cal (R3), no lugar do \"~31 do run4 inteiro\".")
sub("patch em `ferramentas-p7/patch_hold_shadow.py`, **não aplicado no repo**.",
    "patch em `ferramentas-p7/patch_hold_shadow.py`. **Atualização do congelamento:** o listener \"hold\" foi **aplicado** no `topo_wifi.py` (`3290f708…`, R1) e confirmado nos dois hosts (R2: 100 % 3×1, 0 FIN).")
sub("resolve a reprovação (b) do P6 na Vultr e deixa a forma do B7 e o piloto OVH da B4 em aberto.",
    "resolve a reprovação (b) do P6 na Vultr. A forma do B7 e o piloto OVH da B4, que este addendum deixava em aberto, **fecharam na refação R1–R4** (§0A.1).")

# ---------------------------------------------------------------- §6
linha("**Não editei os arquivos de cenário.**",
      "**Os seis cenários estão congelados** (§0A.3): os valores decididos foram gravados por `docs/v6/congelamento/congela_cenarios.py` e nenhum marcador `<Pn>` sobra, então o `preflight.sh` com `PREFLIGHT_CONGELADO=1` aprova. As duas tabelas abaixo são o **registro de antes do congelamento** (11/12 ~15:40 UTC): md5 dos arquivos sobre os quais os pilotos P0–P6 rodaram e o estado de cada linha naquele momento. Os valores e md5 que valem estão na §0A.3.")
linha("md5 atuais, iguais no WSL, na Linode, na Vultr e na OVH (conferido em 11/12 ~15:40 UTC):",
      "md5 **de antes do congelamento**, iguais no WSL, na Linode, na Vultr e na OVH (conferido em 11/12 ~15:40 UTC):")
linha("Estado de cada linha que depende de piloto ou de decisão:",
      "Estado de cada linha que depende de piloto ou de decisão, **como estava antes do portão** (o estado final de cada uma está na §0A.3):")

# ---------------------------------------------------------------- §7
linha("## 7. Código, imagens e dados de referência",
      "## 7. Código, imagens e dados de referência (registro de 11/12 ~15:40 UTC, antes da fase 2)")
linha("**Este md5 NÃO é o final**",
      "**Esta tabela é o estado sobre o qual os pilotos P0–P6 rodaram.** Seis arquivos mudaram depois, na fase 2 (B5, B6, B7, B10, B11, B12): `gen_campaign_emu.sh`, `orchestrator_emu.py`, `topo_wifi.py`, `preflight.sh`, `verify_v6.py` e `accept_v6.py`. Os md5 congelados deles, a impressão digital nova (`125fede4af55`) e o ID novo da `d2/attacker:v6` estão na **§0A.4**; o md5 atual de todos os arquivos está no Apêndice A. As demais linhas desta tabela e as demais imagens não mudaram.")
sub("A `d2/attacker:v6` **vai mudar** com a B6 (e com a B5, se o teto for no orquestrador), e o ID novo entra no PREREG final.",
    "A `d2/attacker:v6` **mudou** com a B6: o ID congelado é `29f2d226426b…` (§0A.4), conferido inteiro com `docker images --no-trunc` na Linode, na Vultr e na OVH.")

# ---------------------------------------------------------------- §8.3
linha("### 8.3 O que ainda falta antes do congelamento",
      "### 8.3 O que faltava antes do congelamento (registro; os 9 itens foram cumpridos, ver §0A)\n\n**Todos os itens abaixo foram cumpridos em 11/12** e o resultado de cada um está na §0A: 1, 3 e 5 na §0A.4 e no `pilotos/P7-ovh.md`; 2 e 6 na §0A.2; 4 na §0A.1 (R4); 7 na §0A.3; 8 na §0A.4; 9 é este arquivo. O texto fica como foi escrito no portão.")

# linhas B4 e B7 da §8.1
sub("(3400 × 3200 = escolha do Douglas). **Falta o piloto de confirmação na OVH que esta linha exige**; os cenários não foram alterados.",
    "(a recalibração é da Vultr). **Congelamento:** o piloto na OVH que esta linha exige foi feito (R4) e a regra escrita antes escolheu `3400,500,15` (§0A.1); `d2v6-xrce.env` e `d3v6-xrce.env` foram gravados com esse valor.")
sub("(patch `ferramentas-p7/patch_hold_shadow.py`, não aplicado). **A B7 precisa do \"hold\", não só da porta aberta.**",
    "(patch `ferramentas-p7/patch_hold_shadow.py`). **A B7 precisa do \"hold\", não só da porta aberta. Congelamento:** o \"hold\" foi aplicado no `topo_wifi.py` (`3290f708…`, R1) e confirmado na Vultr e na OVH (R2: 100 % 3×1, 0 FIN; §0A.1).")

# ---------------------------------------------------------------- §9 (a) e §10 item 1
sub("com cobertura ≥ 90 % e até o `t_end_real` (`sentinela-cauda-descoberta` reprova; rascunho 17);",
    "com cobertura ≥ 90 %. A cauda sem cobertura até o `t_end_real` (`sentinela-cauda-descoberta`) é **aviso**, gravado em `ACCEPT-v6.json`, e não reprova a fatia (B10 item 17; `STALL_CAUDA_REPROVA=0`);")
sub("O código usa hoje `SIL_VOLTA_MIN_N=0`, o texto do plano (rascunho 18);",
    "Os seis cenários congelados usam `SIL_VOLTA_MIN_N=3` (B10 item 18): a fração de volta conjunta só é lida com 3 ou mais silêncios;")
sub("gap 150000 ms, pendente B9)", "gap 150000 ms, decisão B9, §8.2)")

# ---------------------------------------------------------------- §11
linha("Mudanças em relação ao `PREREG-rascunho.md`",
      "Mudanças em relação ao `PREREG-rascunho.md` (md5 `4faf64371977656babdc3046a049fe04`): `versao`; `win_gap_ms` dos clássicos em 150000, como nos pilotos (B9); `dp_tamanho_b` = 70 (P5); campos informativos `estado`, `hosts`, `metrica_xrce`, `bloqueios`, `codigo` e `cenarios`, que o verify ignora; e a lista **`limites`** (§0A.5), que o verify lê. **`\"congelado\": true`.**")
m = re.search(r"```json criterios-v6\n(.*?)\n```", t, re.S)
j = json.loads(m.group(1))
LIM = [("L1", ["D2", "D3"], ["zenoh"], "^RTT .*Scan.*: p(10|50) "),
       ("L2", ["D2", "D3"], ["zenoh"], "^RTT .*Rogue.*: p(10|50) "),
       ("L3", ["D2", "D3"], ["xrce"], "^RTT .*Scan.*: p10 "),
       ("L5", ["D2", "D3"], ["zenoh"], "^DoS-Heavy: (SYN-ACK retransmitido|fluxos com > 3 pacotes) "),
       ("L6", ["D2", "D3"], ["zenoh"], "^(DoS-(Heavy|Light): p90|DoS-Heavy: p50) de "),
       ("L7", ["D2", "D3"], ["xrce", "zenoh"], "^DF: (caudas por longo|mediana de pacotes da cauda) "),
       ("L8", ["NetSecBed"], ["xrce"], "UdpDos: (pacotes|fluxos) por janela "),
       ("L9", ["NetSecBed"], ["xrce"], "EntityFlood: pacotes por janela "),
       ("L10", ["NetSecBed"], ["zenoh"], "Memory: pacotes por janela ")]
novo = {}
for k, v in j.items():
    if k == "versao":
        v = "v6-2026-12-11-CONGELADO"
    elif k == "congelado":
        v = True
    elif k == "estado":
        v = "CONGELADO em " + CARIMBO + ": 6 cenarios gravados, preflight 12 de 12 PRONTO, impressao digital 125fede4af55. Ver PREREG secoes 0 e 0A."
    elif k == "bloqueios":
        v = []
    elif k == "split":
        v = dict(v, xai_win_gap_ms_classico=150000)
    novo[k] = v
novo["limites"] = [dict(id=i, perfis=p, protocolos=q, verificacao=r) for i, p, q, r in LIM]
novo["codigo"] = {"impressao_digital": "125fede4af55",
                  "imagem_attacker_v6": "sha256:29f2d226426be460b43726aff716fd9d7d0546689146e1726b4e551ca1ab9885",
                  "md5": {f: cod_md5[f][1] for f, _ in COD}}
novo["cenarios"] = {c: cen_md5[c][1] for c in CEN}
assert isinstance(novo["split"]["xai_win_gap_ms_classico"], int)
# mesmo estilo do bloco original: uma chave de topo por linha
corpo = "{\n" + ",\n".join(f"  {json.dumps(k, ensure_ascii=False)}: {json.dumps(v, ensure_ascii=False)}" for k, v in novo.items()) + "\n}"
json.loads(corpo)
t = t[:m.start(1)] + corpo + t[m.end(1):]

# ---------------------------------------------------------------- §12
sub("Antes disso: as correções B5/B6 (e B7), reconstruir e recopiar a imagem, o preflight e os pilotos curtos de confirmação somam **~4–6 h**, contadas a partir das decisões da §8.",
    "As correções B5/B6/B7, a imagem, os pilotos de confirmação e o preflight **já foram feitos** (§0A); o relógio acima conta a partir do lançamento.")

# ---------------------------------------------------------------- Apêndice A
L = t.split("\n")
ia = [k for k, l in enumerate(L) if l.startswith("## Apêndice A")][0]
cercas = [k for k in range(ia, len(L)) if L[k].startswith("```")]
a, b = cercas[0], cercas[1]
novas, mudou, faltou = [], [], []
for l in L[a + 1:b]:
    mm = re.match(r"^([0-9a-f]{32})  (\S+)$", l)
    assert mm, l
    p = mm.group(2)
    if not os.path.exists(p):
        faltou.append(p)
        novas.append(l)
        continue
    h = md5(p)
    if h != mm.group(1):
        mudou.append(p)
    novas.append(f"{h}  {p}")
extra = []
ja = {l.split("  ", 1)[1] for l in novas}
for p in ["docs/v6/congelamento/congela_cenarios.py", "docs/v6/congelamento/congela_prereg.py"] + [CD + c for c in CEN]:
    if p not in ja:
        extra.append(f"{md5(p)}  {p}")
import glob
fontes = sorted(glob.glob("d2-emulation/images/attacker/proto_src*/*.c"))
assert len(fontes) == 13
extra += [f"{md5(p)}  {p}" for p in fontes if p not in ja]
cab_a = [f"## Apêndice A: md5 de todo o código (WSL, congelamento, {CARIMBO})", "",
         f"Recalculado no congelamento. Em relação à lista de 11/12 ~15:40 UTC mudaram {len(mudou)} arquivos: " + ", ".join(f"`{p}`" for p in mudou) + ". "
         + (f"Não encontrados (linha mantida como estava): " + ", ".join(f"`{p}`" for p in faltou) + ". " if faltou else "")
         + "Os 13 fontes dos binários de protocolo (`d2-emulation/images/attacker/proto_src*`) entram agora um a um no fim da lista, junto com os 6 cenários congelados e os dois scripts de congelamento; o agregado antigo (`5bdac513d011fe6db5293c16e6ddaf1d`) não trazia o comando exato e por isso não foi recalculado.", ""]
L = L[:ia] + cab_a + ["```"] + novas + extra + L[b:]
t = "\n".join(L)

# ---------------------------------------------------------------- hash final
L = t.rstrip("\n").split("\n")
assert L[-1].startswith("SHA-256 das linhas acima desta (head -n -1): ")
corpo = "\n".join(L[:-1]) + "\n"
h = hashlib.sha256(corpo.encode("utf-8")).hexdigest()
final = corpo + "SHA-256 das linhas acima desta (head -n -1): " + h + "\n"
open(P, "w", encoding="utf-8", newline="\n").write(final)
hf = hashlib.sha256(final.encode("utf-8")).hexdigest()
open(P + ".sha256", "w", newline="\n").write(f"{hf}  PREREG.md\n")
print("mudaram no apêndice:", mudou)
print("faltaram:", faltou)
print("corpo", h)
print("arquivo", hf)
