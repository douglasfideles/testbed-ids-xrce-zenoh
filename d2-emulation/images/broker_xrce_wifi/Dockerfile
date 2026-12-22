# Broker XRCE para o backend Wi-Fi: FROM a imagem de broker do D2 (MicroXRCEAgent v3.0.2) +
# tcpdump (captura na wlan da estação) + dnsmasq (DHCP opcional). Aditivo: não muda o caminho
# bridge, que usa d2/broker_xrce direto.
FROM d2/broker_xrce
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        tcpdump dnsmasq \
    && rm -rf /var/lib/apt/lists/*
CMD ["/bin/bash"]
