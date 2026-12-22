# capture/ — pipeline de captura pcap (D1)

Captura o tráfego da rede de experimento com `tcpdump` na `eth0` do Raspberry Pi 4 (cabo até o AP),
gravando pcap rotacionado em **/mnt/capture/pcaps/** (HD USB ext4) com boot automático.

## `testbed-capture.service`
- `tcpdump -i eth0 -n -B 16384 -Z dfidele -G 3600 -w .../cap_%Y%m%d-%H%M%S.pcap not host 192.168.0.100`
- Rotação **horária** (`-G 3600`); buffer 16MB p/ aguentar flood; exclui o PC do pesquisador (.100).
- `RequiresMountsFor` + `ConditionPathIsMountPoint=/mnt/capture`: **só captura se o HD estiver montado**
  (nunca grava no cartão SD).

## Instalar (no Pi)
```
sudo cp testbed-capture.service /etc/systemd/system/
sudo systemctl daemon-reload
```
Pré-requisito: `tcpdump` instalado; HD ext4 montado em `/mnt/capture` (ver services/ e fstab).

## Uso por campanha (NÃO deixar ligado 24/7)
- Início da campanha/piloto: `sudo systemctl enable --now testbed-capture`  (enable = volta após queda de energia)
- Fim: `sudo systemctl disable --now testbed-capture`
- Logs: `journalctl -u testbed-capture -f` ; arquivos: `ls -lh /mnt/capture/pcaps/`
- Lembre: só o broker do protocolo ativo ligado (ver services/README) — captura é a mesma p/ os dois.

## ATENÇÃO — energia do HD
O HD mecânico bus-powered deu brownout no USB do Pi sob escrita pesada. Pra captura de 3 dias
(com flood), usar **hub USB alimentado ou SSD**. Pro piloto curto, o HD direto costuma aguentar.
