# PROVISIONAMENTO da v6 (Fase 1, seção 2.5 do PLANO-V6) + item 3 (D1-v6)

11/12/2026, 11:47–12:15 UTC. Papel: provisionador. Nenhuma captura foi lançada (nem piloto, nem rodada de 3 h), a trilha NetSecBed-v2 não foi tocada, nada foi para o git e nada foi para o Drive. Não usei a safegrid-ai. Não parei nem matei contêiner ou processo de ninguém: no começo e no fim, nenhuma das três VMs tinha contêiner rodando (`docker ps` vazio). Não alterei nenhum arquivo de código (por isso não há `.orig-v6` novo). Os únicos arquivos locais novos são este relatório, `docs/v6/d1-v6/` e `docs/v6/provisionamento/preflight/`.

## 0. Resultado em uma tabela

| Passo | Resultado |
|---|---|
| (1) Código sincronizado WSL → Linode → Vultr e WSL → OVH | **OK.** A impressão digital dos 29 arquivos do `preflight.sh` é **`d9359d5e5145`** no WSL, na Linode, na Vultr e na OVH |
| (2) `d2/attacker:v6` reconstruída na Linode e copiada | **OK.** `sha256:fb625250cf5c…`, com o orquestrador `f969d8d9…` dentro, igual ao local. Copiada para a Vultr e para a OVH (mesmo ID). A Vultr recebeu também as imagens do Zenoh |
| (3) OVH: hwsim, ambiente, wmediumd-bigbuf, imagens | **OK.** `linux-modules-extra` do 6.8.0-106 (atual) e do 6.8.0-155 instalados, `mac80211_hwsim` carrega (phy0/phy1) e descarrega. `setup_vps.sh` etapas 1–6 com `DEV_USER=ubuntu`. bigbuf em `/opt/wmediumd-bigbuf/wmediumd`. `rmem_max` = 16 MB. Sanidade Wi-Fi `native`, `docker` e `wired`: PASS |
| (4) `preflight.sh` | **12 de 12 PRONTO** (6 cenários × Vultr e OVH). Único aviso: os marcadores de piloto `<Pn>` pendentes, que é o esperado antes da Fase 3. A Linode é recusada como host de captura, como deve ser |
| (5) Item 3: relimpeza do D1 Zenoh → `D1-v6` | **OK.** Scan no limpo: **551 → 827** (+276 fluxos UDP 7447 do atacante .102 para o broker .101). As demais classes são iguais nos dois modos. O sem-ruído é **byte a byte igual** ao D1 (md5 `09121593…`). O XRCE foi copiado sem mudança (md5 conferido) |

## 1. Código (passo 1)

**O que foi sincronizado.** Só código, com `rsync -aRc` (por checksum, então só o que mudou de conteúdo foi copiado) e **sem `--delete`**: `d2-emulation`, `processing`, `configs`, `attacks`, `services`, `firmware/traces_edge-iiotset` (o `topo_wifi.py` lê os traços de lá) e `docs/v6`. Ficaram de fora `.git`, `datasets-*`, `runs/`, `paper/`, `docs/*-v*`, `xai/`, `research/`, `d2-emulation/{data,capture,pilot-ataques,capacidade,campaigns}`, `*.pcap`, `*.csv`, `*.parquet`, `*.zip`, `*.tgz`, `*.pdf`, `*.mp4`, `*.log`, `__pycache__`. A lista está em `/root/analise/excl-v6sync.txt` na Linode. O volume foi de ~12,5 MB.

**O que mudou de conteúdo** nas VMs (14 arquivos na Linode e 12 na Vultr; a Vultr já tinha as versões atuais do `transfer_xai.py` e do `report_netsecbed_wifi.py`): `gen_campaign_emu.sh`, `orchestrator_emu.py`, `accept_slice.sh`, `discpoison_prober.py`, `preflight.sh`, `recap_extra.sh`, `reextract_split.sh`, `sanity_wifi.py`, `topo_wifi.py`, `wifi_finalize.sh`, `wifi_round.sh`, `clean_dataset.py` (+ `transfer_xai.py` e `report_netsecbed_wifi.py` na Linode). Todos são as versões das frentes c1–c6. As cópias anteriores ficaram ao lado, com o sufixo **`.pre-v6sync`**. Antes de copiar, conferi com `rsync -u` que nenhuma VM tinha uma versão **mais nova** que a local de algum arquivo que mudaria de conteúdo. Nenhuma tinha. O único caso de remoto mais novo foi `d2-emulation/campaigns/campaign-zenoh-emu.yaml`, que é saída gerada, e por isso ficou fora da sincronização. As versões anteriores da Vultr tinham o mesmo md5 das da Linode (ex.: `topo_wifi.py` `076e1c2a`, orquestrador `6c3d0454`).

- Tropeço meu, já corrigido: na passagem Linode → Vultr, os `.pre-v6sync` recém-criados na Linode foram junto e geraram cópias `*.pre-v6sync.pre-v6sync` na Vultr. O conteúdo era idêntico, conferido por md5. Apaguei as duplicatas e também os dois `.pre-v6sync` que não vinham da Vultr (`transfer_xai.py` e `report_netsecbed_wifi.py`). Na Vultr ficaram 12 `.pre-v6sync`, que são as versões dela de antes da sincronização.
- OVH: a cópia foi direta do WSL para `/home/ubuntu/testbed-d2wifi` (máquina nova, 298 arquivos).

## 2. Imagens (passo 2)

`d2/attacker:v6` foi reconstruída na Linode com `docker build -t d2/attacker:v6 -f images/attacker/Dockerfile.v6 images/attacker` (Dockerfile.v6 `8775d7d9`, base `d2/attacker:unified` `3034153b`). A imagem anterior, que só tinha o c1 (orquestrador `e3f70d14`), continua na Linode com a etiqueta `d2/attacker:v6-c1-e3f70d14` (`2eed5e57`).

| Imagem | ID | Linode | Vultr | OVH |
|---|---|---|---|---|
| `d2/attacker:v6` (orquestrador `f969d8d9`, 13 binários em `/opt/bin`) | `fb625250cf5c` | construída | copiada | copiada |
| `d2/broker_zenoh_wifi` | `b7756c2de0f4` | sim | **copiada** | copiada |
| `d2/node_zenohpico` | `dde2f30ea3bd` | sim | **copiada** | copiada |
| `eclipse/zenoh:1.10.1` | `23aa45584975` | sim | **copiada** | copiada |
| `d2/broker_xrce_wifi` | `c9c466b04b8f` | sim | já tinha | copiada |
| `d2/node_xrce` | `d604094d2b7b` | sim | já tinha | copiada |
| `d2/processing` | `cde007a16c13` | sim | já tinha | copiada |
| `d2/analysis` | `b6f03d38b05e` | sim | já tinha | copiada |

Todas as cópias foram por `docker save | gzip -1 | ssh … docker load`, e os IDs foram conferidos no destino. A cópia para a OVH saiu da Linode com o agente SSH encaminhado a partir do WSL, porque a Linode não tem chave para a OVH. O agente foi encerrado no fim, e não mexi em nenhum `authorized_keys`. **A mais do plano:** as imagens do Zenoh também foram para a OVH (~1 GB), para que a fatia de controle cruzado (Zenoh na OVH, seção 2.4) seja possível sem outra rodada de provisionamento.

## 3. OVH (passo 3)

| Item | Estado |
|---|---|
| Host | `b3-16-2026-12-07-12-02`, OpenStack (kvm), AMD EPYC-Milan, 4 vCPU, 15 GB, Ubuntu 24.04.4, kernel em uso 6.8.0-106 (o 6.8.0-155 entra no próximo boot) |
| `linux-modules-extra-6.8.0-106-generic` e `-6.8.0-155-generic` | instalados (`apt`, rc=0). O espelho da OVH baixou sem bloqueio. O `mac80211_hwsim.ko.zst` existe nos dois kernels |
| Teste do hwsim | `modprobe mac80211_hwsim radios=2` → phy0 e phy1; `modprobe -r` → descarregado. Nada fica persistente no boot (o `setup_vps.sh` também apaga `hwsim.conf`) |
| `setup_vps.sh` | etapas 1–6 com `DEV_USER=ubuntu REPO=/home/ubuntu/testbed-d2wifi` (cópia sem a etapa 7 em `~/setup_hoststack.sh`, como o `provision_vultr.sh` fez na Vultr). **A etapa 7 (build das imagens) foi pulada de propósito:** as imagens vieram da Linode, para terem o mesmo ID em todos os hosts. Log: `~/v6_setup.log` |
| Efeitos colaterais do setup | o `ubuntu` entrou no grupo `docker`. Pacotes do apt da etapa 1 (OVS ativo; o serviço do daemon de AP do apt fica `masked`, como na Vultr). A imagem `hello-world` foi baixada pelo teste do Docker |
| Mininet-WiFi, Containernet, wmediumd | os mesmos commits da Linode e da Vultr: `90c2d1df` (mininet-wifi), `6560585c` (containernet), `63e9fc99` (wmediumd). São também os HEADs atuais do upstream. `mn_wifi` e `containernet` instalados em `/usr/local/lib/python3.12/dist-packages`, como na Vultr |
| wmediumd-bigbuf | `build_wmd_bigbuf.sh` da Linode (md5 `21161d6c`), com só o `SRC` trocado para `/home/ubuntu/wmediumd` (`~/build_wmd_bigbuf_ovh.sh`). Depois, `install -D` em `/opt/wmediumd-bigbuf/wmediumd`. O binário tem md5 `4edbd6ba` (Vultr: `46f541b6`), mas o fonte com o patch é igual (`wmediumd.c` `b0de37a0` nos dois), assim como o gcc (13.3.0), a libnl (3.7.0) e o código de máquina (`objdump -d` `fe26adb8` nos dois). A diferença está só nos caminhos de build gravados no binário (`/home/ubuntu/wmediumd` × `/root/wmediumd`) |
| `net.core.rmem_max` | 212992 → **16777216**, gravado em `/etc/sysctl.d/90-v6-wmediumd-rmem.conf` para sobreviver ao boot no kernel 155. Sem isso, o `WMD_NL_RCVBUF=262144` seria cortado em silêncio e o `wifi_round.sh` abortaria |
| Sanidade Wi-Fi (`sanity_wifi.py`, imagem `d2/node_xrce`) | `native` PASS (0 % de perda), `docker` PASS (0 %), **`wired` PASS** (0 %; broker no cabo, a etapa da c5). No fim: hwsim descarregado, 0 contêiner, 0 netns |
| Disco | 81 GB livres |

**Vultr (para comparar):** Intel Broadwell, 6 vCPU, hipervisor "microsoft", kernel 6.8.0-151, Ubuntu 24.04.5, 220 GB livres. Também rodei a sanidade nela, com o código novo: `native` PASS e `wired` PASS (0 %). O hwsim, que estava carregado sem uso, foi descarregado pela limpeza da sanidade, e o `topo_wifi.py` o recarrega sozinho. **Atenção:** o `rmem_max` de 16 MB da Vultr está só em tempo de execução, sem nada em `/etc/sysctl.d`. Se a Vultr reiniciar, ele volta a 212992 e o `wifi_round.sh` aborta (falha segura). Não mudei isso.

## 4. Preflight (passo 4)

Comando, em cada host: `PREFLIGHT_BASE=/root/runs/v6 bash d2-emulation/wifi/preflight.sh d2-emulation/wifi/scenarios/v6/<cenário>.env` (na OVH, com `sudo` e a partir de `/home/ubuntu/testbed-d2wifi`). Saídas (sem as cores) em `docs/v6/provisionamento/preflight/`, e também em `/root/runs/v6/preflight/` nos dois hosts.

| Cenário (md5) | Vultr | OVH | Host pela S2 |
|---|---|---|---|
| `d2v6-zenoh` (`6b363be2`) | PRONTO | PRONTO | Vultr |
| `d3v6-zenoh` (`de92a790`) | PRONTO | PRONTO | Vultr |
| `nsv6-zenoh` (`66317b78`) | PRONTO | PRONTO | Vultr |
| `nsv6-xrce` (`661e4137`) | PRONTO | PRONTO | Vultr |
| `d2v6-xrce` (`3a664196`) | PRONTO | PRONTO | OVH |
| `d3v6-xrce` (`90941256`) | PRONTO | PRONTO | OVH |

Em todos: impressão digital do código `d9359d5e5145`, orquestrador dentro da imagem igual ao local (`f969d8d9`), campanha gerada com o mesmo número de janelas da congelada (279 nos clássicos, 84 no NetSecBed XRCE, 88 no NetSecBed Zenoh), hwsim disponível, bigbuf executável, `rmem_max` ≥ 262144, `d2/analysis` para o `silence2.py`, **nenhum contêiner rodando** e disco ≥ 60 GB. Os únicos avisos são os marcadores pendentes (`<P1> <P2> <P3> <P6>` no Zenoh clássico, `<P1> <P3> <P6>` no XRCE clássico, `<P1> <P3> <P5>` no NetSecBed XRCE, `<P1> <P3> <P4> <P5>` no NetSecBed Zenoh). Com `PREFLIGHT_CONGELADO=1` eles viram FALTA, e isso só será resolvido na Fase 3.

Linode (`d2v6-xrce`): mesma impressão digital, e **1 FALTA**: "host 'Linode' é de ANÁLISE: nenhuma captura v6 aqui". É o comportamento correto. WSL (`PREFLIGHT_LOCAL=1`, `d2v6-zenoh`): PRONTO, mesma impressão digital.

## 5. Item 3: D1 Zenoh relimpo → `D1-v6` (passo 5)

**Como.** O CSV bruto do run5 (`d1-physical/run5/dataset-zenoh.csv`, 2,24 GB) não existia em nenhuma VM. Mandei-o do D: para a Linode com `rsync -z` (90 MB pela rede, ~50 s). Os rótulos `labels/run5/labels-zenoh-3d.validas.csv` têm o md5 `98e5019b`, igual ao da cópia já existente em `/root/analise/labels/run5/`. Depois rodei exatamente a seção 3.5, com `nice`, numa sessão destacada:

```
/root/analise/jobs-d1z-v6.txt:
D1|d1-physical/run5/dataset-zenoh.csv|192.168.0.102|labels/run5/labels-zenoh-3d.validas.csv|D1-v6|zenoh
JOBS_FILE=/root/analise/jobs-d1z-v6.txt bash processing/regen_mitm_v2.sh /root/mitm-work-d1v6
```

O código foi o sincronizado no passo 1: `relabel_mitm.py` `7dcf8958` e `clean_dataset.py` `4db20aa3`, idênticos aos locais. O tempo foi de 11:53 a 12:00 UTC. Log em `/root/analise/regen-d1v6.nohup`.

**Conferência (diff dos `report.json`, arquivo completo em `docs/v6/d1-v6/diff-D1-x-D1-v6.txt`):**

| Classe | limpo D1 → D1-v6 | sem-ruído D1 → D1-v6 |
|---|---|---|
| Benign | 3.429 → 3.429 | 3.429 → 3.429 |
| DiscoveryFlood | 197 → 197 | 236 → 236 |
| DoS-Heavy | 1.940.483 → 1.940.483 | 1.940.483 → 1.940.483 |
| DoS-Light | 515.279 → 515.279 | 515.279 → 515.279 |
| Fuzzing | 25.287 → 25.287 | 25.287 → 25.287 |
| MitM | 60 → 60 | 123 → 123 |
| RoguePublisher | 120 → 120 | 120 → 120 |
| **Scan** | **551 → 827** | 2.763.081 → 2.763.081 |

- **Limpo:** `fluxos_limpo` 2.485.406 → 2.485.682. O `diff` linha a linha dos CSVs dá **0 linhas removidas e 276 acrescentadas**, todas `protocol=17`, `dst_port=7447`, `192.168.0.102 → 192.168.0.101`. São as sondas UDP 7447 do Scan, que a regra de 19/11 passou a contar como "Zenoh proto (UDP 7447)". O cabeçalho é igual.
- **Sem-ruído:** o CSV tem o md5 `091215939700…`, **idêntico** ao do D1. O `report.json` só muda na contabilidade: as 276 sondas passam de "Scan UDP fora do protocolo" para "Zenoh proto (UDP 7447)", e a lista top-30 de portas ganha uma entrada de DiscoveryFlood (`dport 41421`, 1 fluxo) no lugar que o `Scan dport 7447` deixou. É efeito de exibição.
- **Rerrotulagem do MitM:** as mesmas contagens do relatório de 17/11 (60 rerrotulados, 60 janelas, 3 janelas sem fluxo rerrotulado). O `relabel_mitm.py` atual só acrescenta os campos `pacotes_nos_rerrotulados` e `por_fatia` e não grava mais `regra_final`.
- **XRCE copiado sem mudança:** `dataset-xrce.csv` limpo `288f8a27…` e sem-ruído `f745e433…`, iguais aos do D1. Os `report.json` também são iguais (`137a6ce1`, `87a40e0f`).

**Onde ficou:**
- Linode `/root/testbed-d2wifi/datasets-{limpos,sem-ruido}/D1-v6/` (saída da cadeia) e **`/root/analise/datasets-{limpos,sem-ruido}/D1-v6/`** (cópia para a análise, onde já estão `D1`, `D1-r2` etc.). São cópias reais, não hardlinks, porque o `regen_mitm_v2.sh` regrava por `cp`.
- Linode `/root/testbed-d2wifi/d1-physical/run5/dataset-zenoh.{csv,mitm.csv,mitm.report.json}` (entrada e saída intermediária). Do diretório de trabalho `/root/mitm-work-d1v6` ficaram só o log e o diff (188 KB). Os CSVs duplicados de lá foram apagados.
- Local: `docs/v6/d1-v6/datasets-{limpos,sem-ruido}/D1-v6/dataset-{xrce,zenoh}.report.json`, `docs/v6/d1-v6/dataset-zenoh.mitm.report.json` e `docs/v6/d1-v6/diff-D1-x-D1-v6.txt`. Os CSVs não foram trazidos, porque o D: é lento e o C: está cheio.
- Disco da Linode: 85 → 69 GB livres.

## 6. Pendências e ressalvas (honestas)

1. **Fase 2 não começou.** Nenhum piloto (P0–P6) foi rodado. Todos os `<Pn>` dos cenários continuam com os valores provisórios da v5. O "DoS in-band com o broker no cabo" (Zenoh Heavy e Light, e o XRCE Heavy) **ainda não foi medido**. A sanidade `wired` só prova que a topologia sobe e passa ping e multicast.
2. **O P0 continua obrigatório nas duas máquinas.** O `stall.py` de 08/12 (Vultr no máximo 21 ms, OVH 3,7 ms) foi medido com as máquinas ociosas. A OVH nunca rodou fatias, e a Vultr tem steal de até 12 % sob carga (D3).
3. **OVH com kernel novo pendente.** O `linux-image-6.8.0-155` entra no próximo boot, e o extra dele já está instalado. Se ela reiniciar entre o P0 e a captura, o kernel muda. Nesse caso, o manifesto e o PREREG precisam registrar qual kernel valeu (o ideal é não reiniciar até o fim da v6, ou reiniciar **antes** do P0).
4. **`rmem_max` da Vultr não é persistente** (seção 3). Não alterei, mas vale gravar em `/etc/sysctl.d/` antes da Fase 4 se houver risco de reboot.
5. **Binários compilados localmente na OVH** (wmediumd, wmediumd-bigbuf e o daemon de AP do mn-wifi) têm md5 diferente dos da Vultr, com os mesmos commits e o mesmo compilador. No bigbuf conferi que o código de máquina é idêntico. Nos outros dois, não. Se o PREREG congelar md5 de binário, use o md5 **por host**.
6. **`d2/attacker:v6` precisa ser reconstruída e recopiada** se o `orchestrator_emu.py` mudar de novo (o preflight acusa isso). A imagem antiga só com o c1 está na Linode como `v6-c1-e3f70d14` e pode ser apagada quando ninguém precisar mais dela.
7. **`docs/v6/janelas-calibracao.csv` oficial** (frente c4) dependia do D1-v6. Agora ele existe em `/root/analise/datasets-*/D1-v6/` e esse passo pode ser feito.
8. **Fora da minha frente, e ainda abertas** (ver c6): o broker cabeado no NetSecBed (os `nsv6-*` estão como estação), o filtro automático "só a 1ª janela de DP" e a decisão do `KEEP_VPCAP`.
9. **Restos nos hosts** (pequenos, deixados como proveniência): Linode `/root/analise/{excl-v6sync.txt,push_v6_vultr.sh,push_v6_vultr.log,jobs-d1z-v6.txt,regen-d1v6.nohup,dry-vultr*.txt}`; OVH `~/{v6_modextra.sh,v6_modextra.log,setup_hoststack.sh,v6_setup.log,build_wmd_bigbuf*.sh}`, `/root/wmediumd-bigbuf`, `/etc/sysctl.d/90-v6-wmediumd-rmem.conf`; Vultr e OVH `/root/runs/v6/preflight/`; `.pre-v6sync` na Linode (14) e na Vultr (12).

## 7. Fase 2, B12 (11/12/2026): traços dos nós e estado que não sobrevive a reboot

**Traços dos nós.** O `topo_wifi.py` monta `firmware/traces_edge-iiotset/node<k>.csv` (k = (i−1) mod 4 + 1) em `/trace.csv` de cada nó por bind-mount. Na OVH os `.csv` faltaram. O Docker então criou **diretórios vazios** com esses nomes, os nós subiram sem traço e o `mirror_xrce` saiu sem dizer nada. O `preflight.sh` passou a ter a seção `-- traços dos nós --`, que vale para todo cenário, v6 ou não. Ela reprova (FALTA) com mensagem própria quando o diretório de traços falta, quando algum `node1..node4.csv` é diretório, quando falta, quando não é arquivo regular ou quando está vazio. Também respeita `TRACES` do ambiente, como o `topo_wifi.py`.

**Estado de host que não persiste (registrar; não mexer sem combinar):**

- **Vultr, `net.core.rmem_max`:** está em 16777216 **só em tempo de execução**. Nada em `/etc/sysctl.d` o grava (conferido 11/12: só os arquivos padrão `10-*`, `99-sysctl.conf` e `99-vultr-ipv6-privacy.conf`). Se a Vultr reiniciar, ele volta a 212992. O `WMD_NL_RCVBUF=262144` é cortado em silêncio pelo kernel, e o `wifi_round.sh` aborta (falha segura). O bloco v6 do preflight reprova nesse caso. Para reaplicar: `sysctl -w net.core.rmem_max=16777216`. A OVH já tem `/etc/sysctl.d/90-v6-wmediumd-rmem.conf`.
- **OVH: NÃO pode reiniciar até o fim da v6.** O próximo boot entra no kernel `6.8.0-155`, e o P0, a sanidade e o bigbuf foram feitos no `6.8.0-106`. A decisão do portão (B12) registra que, com a troca de kernel, o hwsim para. Situação em 11/12: kernel em uso `6.8.0-106-generic`, `/boot/vmlinuz-6.8.0-155-generic` presente e o `.ko.zst` do hwsim existe nos dois kernels. Mesmo assim, nada (hwsim, wmediumd-bigbuf, P0) foi carregado ou medido no 155. Se ela reiniciar, o P0 dela não vale mais e a pilha tem de ser revalidada antes de qualquer captura.
