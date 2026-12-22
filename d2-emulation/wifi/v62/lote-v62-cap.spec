# Piloto v6.2, segunda parte (ADENDO-v6.1 seção 23.1): braço de controle com um segundo ponto de captura, no lado do atacante.
# Igual ao ctl (atacante v6 congelado). Roda SOZINHO, depois dos três braços, para não mexer neles.
d2v6-zenoh.env ctl-cap 154 BENIGN,ATTACK-DoS-Heavy:3 NODE_IMAGE_ZENOH=d2/node_zenohpico:v61 ZP_TCP_EOR=1 ZP_TCP_SNDBUF=6144
