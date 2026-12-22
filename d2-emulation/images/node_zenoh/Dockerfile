FROM python:3.11-slim

ENV DEBIAN_FRONTEND=noninteractive
# Utilitários de rede p/ o experimento (ethtool: desligar offload de checksum e
# gravar checksums corretos no pcap; iproute2/ping p/ diagnóstico).
RUN apt-get update && apt-get install -y --no-install-recommends \
        iproute2 iputils-ping ethtool ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# eclipse-zenoh 1.10.1 = MESMA linha minor do zenoh-pico (1.10.1) do nó físico D1.
RUN pip install --no-cache-dir eclipse-zenoh==1.10.1

COPY mirror_zenoh.py /mirror_zenoh.py
RUN chmod +x /mirror_zenoh.py

# O trace nodeN.csv é montado em /trace.csv via volume no run_campaign.sh.
# Config por NODE_ID/ROUTER_IP via environment. Lançado manualmente pelo runner.
CMD ["/bin/bash"]
