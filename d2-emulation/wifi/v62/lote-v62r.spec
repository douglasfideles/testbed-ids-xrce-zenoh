# Piloto v6.2 (ADENDO-v6.1 §27.3): fim de sessão do nó como no ESP32 (injetor lwip_rst.py) + atacante v62b.
# ctl62 = v6.1 + v62b, sem injetor; rst62a/rst62b = com injetor (sementes 172xx e 173xx). Pela sombra V62.
d2v6-zenoh.env ctl62 171 BENIGN,ATTACK-DiscoveryFlood:6,ATTACK-DoS-Heavy:3 FLOOD_GAP_S=345 NODE_IMAGE_ZENOH=d2/node_zenohpico:v61 ZP_TCP_EOR=1 ZP_TCP_SNDBUF=6144 ATTACKER_IMAGE=d2/attacker:v62b
d2v6-zenoh.env rst62a 172 BENIGN,ATTACK-DiscoveryFlood:6,ATTACK-DoS-Heavy:3 FLOOD_GAP_S=345 NODE_IMAGE_ZENOH=d2/node_zenohpico:v61 ZP_TCP_EOR=1 ZP_TCP_SNDBUF=6144 ATTACKER_IMAGE=d2/attacker:v62b NODE_LWIP_RST=1
d2v6-zenoh.env rst62b 173 BENIGN,ATTACK-DiscoveryFlood:6,ATTACK-DoS-Heavy:3 FLOOD_GAP_S=345 NODE_IMAGE_ZENOH=d2/node_zenohpico:v61 ZP_TCP_EOR=1 ZP_TCP_SNDBUF=6144 ATTACKER_IMAGE=d2/attacker:v62b NODE_LWIP_RST=1
