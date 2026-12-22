# processing/

Pós-processamento: **pcap → fluxos → dataset rotulado (CICIDS)**.

## Scripts
- `extract_features.py` — pcap → fluxos via **nfstream** (1 CSV de fluxos por pcap; resumível).
- `label_flows.py` — casa fluxo × janela de ataque por **tempo + IP do atacante** → 3 colunas
  de rótulo: `Protocol` (XRCE-DDS/Zenoh), `Attack_Type` (Benign/Recon/Scan/MitM/Fuzzing/
  DiscoveryFlood/DoS-Light/DoS-Heavy/RoguePublisher), `Label` (Normal/Attack).
- `relabel_xrce_from_pcap.py` — reconstrói as janelas XRCE a partir do pcap (ver `labels/run3/REBUILD-NOTES.md`);
  usado porque o relógio do Orange andou na fase XRCE. A fase Zenoh usa os rótulos originais.
- `run_pipeline.sh <dir_pcaps> <dir_saida>` — roda tudo e separa por fase.

## Ferramenta de fluxos: nfstream (não CICFlowMeter)
CICFlowMeter-Java precisa de JRE (ausente na máquina) e o `cicflowmeter`-py (scapy) é lento
demais p/ 72h (~70M pacotes; scan/flood geram milhões de micro-fluxos). **nfstream 6.x**
(backend C/libpcap + nDPI) faz ~1M pacotes/min e extrai features bidirecionais + estatísticas
(tamanho de pacote, IAT, flags TCP) equivalentes em espírito às do CICIDS. Usar a MESMA
ferramenta no pcap real e no espelho IoTZoo. Instalar: `pip install nfstream`.

## Regra de rotulagem
`192.168.0.102` é atacante DEDICADO (só infra benigna: NTP/DHCP/mDNS/multicast de manutenção).
Um fluxo é **Attack** se envolve `.102` (fora de infra) e cai numa janela; os ESP32
(.103/.105/.106 ou .107/.108/.109) ficam **Benign** mesmo durante um ataque. Janelas vêm com
banda de guarda de 2 s e são estendidas à duração nominal de 2 min; bordas vazadas usam a
janela mais próxima ou a assinatura — nenhum ataque de `.102` vira benigno.

**Limitação:** ataques L2/ARP (Recon `nmap -sn`, MitM `arpspoof`) geram poucos fluxos IP
(nfstream é L3/L4); o grosso do sinal dessas classes está no pcap bruto. Medir volume por
pacote E por fluxo (a razão do nosso tráfego difere do CICIDS).

## Uso
```
pip install nfstream                       # no venv
./run_pipeline.sh /mnt/capture/pcaps data  # -> d1-physical/dataset-xrce.csv, d1-physical/dataset-zenoh.csv
```
