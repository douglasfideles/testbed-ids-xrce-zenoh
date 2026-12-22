# Piloto v6.1 do Benign do Zenoh, lote 2 (ADENDO-v6.1 seção 10): réplicas no D2 e as duas configurações no D3 (10 nós)
d2v6-zenoh.env eor-sb4608-b 141 BENIGN,ATTACK-DiscoveryFlood:6 FLOOD_GAP_S=345 NODE_IMAGE_ZENOH=d2/node_zenohpico:v61 ZP_TCP_EOR=1 ZP_TCP_SNDBUF=4608
d2v6-zenoh.env eor-sb6144-b 142 BENIGN,ATTACK-DiscoveryFlood:6 FLOOD_GAP_S=345 NODE_IMAGE_ZENOH=d2/node_zenohpico:v61 ZP_TCP_EOR=1 ZP_TCP_SNDBUF=6144
d3v6-zenoh.env d3-eor-sb4608 143 BENIGN,ATTACK-DiscoveryFlood:6 FLOOD_GAP_S=345 NODE_IMAGE_ZENOH=d2/node_zenohpico:v61 ZP_TCP_EOR=1 ZP_TCP_SNDBUF=4608
d3v6-zenoh.env d3-eor-sb6144 144 BENIGN,ATTACK-DiscoveryFlood:6 FLOOD_GAP_S=345 NODE_IMAGE_ZENOH=d2/node_zenohpico:v61 ZP_TCP_EOR=1 ZP_TCP_SNDBUF=6144
