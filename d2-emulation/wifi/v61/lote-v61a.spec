# Piloto v6.1 do Benign do Zenoh, lote 1 (ADENDO-v6.1 seções 3.5 e 5): 6 janelas de DiscoveryFlood com 345 s de benigno entre elas; controle + 4 configurações
d2v6-zenoh.env base 131 BENIGN,ATTACK-DiscoveryFlood:6 FLOOD_GAP_S=345
d2v6-zenoh.env eor 132 BENIGN,ATTACK-DiscoveryFlood:6 FLOOD_GAP_S=345 NODE_IMAGE_ZENOH=d2/node_zenohpico:v61 ZP_TCP_EOR=1
d2v6-zenoh.env eor-sb4608 133 BENIGN,ATTACK-DiscoveryFlood:6 FLOOD_GAP_S=345 NODE_IMAGE_ZENOH=d2/node_zenohpico:v61 ZP_TCP_EOR=1 ZP_TCP_SNDBUF=4608
d2v6-zenoh.env eor-sb6144 134 BENIGN,ATTACK-DiscoveryFlood:6 FLOOD_GAP_S=345 NODE_IMAGE_ZENOH=d2/node_zenohpico:v61 ZP_TCP_EOR=1 ZP_TCP_SNDBUF=6144
d2v6-zenoh.env eor-sb8192 135 BENIGN,ATTACK-DiscoveryFlood:6 FLOOD_GAP_S=345 NODE_IMAGE_ZENOH=d2/node_zenohpico:v61 ZP_TCP_EOR=1 ZP_TCP_SNDBUF=8192
