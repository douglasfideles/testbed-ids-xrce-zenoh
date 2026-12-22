# Serviços systemd dos brokers (Raspberry Pi 4, `dfidele`)

Boot automático dos brokers no Pi (recupera após religamento do nobreak — §13).
Instalar em `/etc/systemd/system/` e `systemctl daemon-reload`.

- `xrce-agent.service` → Micro XRCE-DDS Agent v3.0.2 (UDP :8888).
- `zenohd.service` → Zenoh router v1.10.1 (TCP :7447).
- `zenoh-sink.service` → subscriber de `testbed/telemetry` (`zenoh_sink.py`, eclipse-zenoh 1.10.1),
  ligado ao zenohd por localhost (não aparece no pcap). **Obrigatório na campanha Zenoh**: sem
  subscriber, o zenoh-pico 1.x não envia os `put` (write filter/interest) e o benigno vira só
  keepalive (foi o que aconteceu no run3). Grava msgs/min por nó em `/mnt/capture/zenoh-sink.csv`.
  Instalar do PC: `services/install_zenoh_sink.sh` (leva a wheel aarch64 de `services/wheels/`).

## IMPORTANTE — separação de campanhas (§1)
XRCE e Zenoh **nunca** capturam juntos. O `zenohd` faz *scouting* multicast periódico
(224.0.0.224:7446) que **poluiria** um pcap de campanha XRCE. Então, por campanha,
habilite SÓ o broker ativo:

- Campanha XRCE:  `sudo systemctl enable --now xrce-agent;  sudo systemctl disable --now zenohd`
- Campanha Zenoh: `sudo systemctl enable --now zenohd;      sudo systemctl disable --now xrce-agent`
  (o `zenoh-sink` acompanha o `zenohd`: `PartOf=` + `WantedBy=zenohd.service`)

Durante a campanha, apenas os 3 nós ESP32 do protocolo ativo ficam ligados.

## Comandos úteis
- status: `systemctl status xrce-agent zenohd`
- logs:   `journalctl -u xrce-agent -f`  /  `journalctl -u zenohd -f`
