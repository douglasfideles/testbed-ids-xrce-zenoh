# Reconstrução dos rótulos XRCE a partir do pcap

Gerado por `relabel_xrce_from_pcap.py` (relógio do Pi, correto).
Original (hora do Orange, desalinhado) preservado em `labels-xrce-3d.orange-clock.bak`.

- janelas detectadas: **213**
- cobertura: 2026-10-25T22:37:41 -> 2026-10-27T10:24:14
- por classe: {'ATTACK-MitM': 45, 'ATTACK-Recon': 48, 'ATTACK-RoguePublisher': 47, 'ATTACK-DiscoveryFlood': 44, 'ATTACK-Fuzzing': 9, 'ATTACK-Scan': 8, 'ATTACK-DoS-Heavy': 6, 'ATTACK-DoS-Light': 6}
- DoS-Heavy detectados: ['2026-10-26T12:18:21', '2026-10-26T16:26:05', '2026-10-26T20:33:50', '2026-10-27T00:18:21', '2026-10-27T04:26:05', '2026-10-27T08:33:50']

## Buraco (Wi-Fi do Orange travou)
Zona morta ~26/10 02:09-07:47 (sem ataques). Entre ~08:26-11:10 só rodou um
port_scan LENTO (nmap -sT rastejando a ~1/s sob Wi-Fi ruim, bloqueou o orquestrador).
