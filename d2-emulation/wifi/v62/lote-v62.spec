# Piloto v6.2 do início da janela de DoS-Heavy do Zenoh (ADENDO-v6.1 seção 23). D2, nós v6.1; 3 janelas de DoS-Heavy por braço.
# ctl = controle (atacante v6 congelado); roda pela sombra como os outros, porque só ela repassa ZP_TCP_* aos nós.
d2v6-zenoh.env ctl 151 BENIGN,ATTACK-DoS-Heavy:3 NODE_IMAGE_ZENOH=d2/node_zenohpico:v61 ZP_TCP_EOR=1 ZP_TCP_SNDBUF=6144
d2v6-zenoh.env over0 152 BENIGN,ATTACK-DoS-Heavy:3 NODE_IMAGE_ZENOH=d2/node_zenohpico:v61 ZP_TCP_EOR=1 ZP_TCP_SNDBUF=6144 ATTACKER_IMAGE=d2/attacker:v62a
d2v6-zenoh.env over0-b1s 153 BENIGN,ATTACK-DoS-Heavy:3 NODE_IMAGE_ZENOH=d2/node_zenohpico:v61 ZP_TCP_EOR=1 ZP_TCP_SNDBUF=6144 ATTACKER_IMAGE=d2/attacker:v62b
