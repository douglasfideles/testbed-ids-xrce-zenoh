FROM python:3.11-slim
ENV DEBIAN_FRONTEND=noninteractive

# nfstream traz wheels binários (libpcap/nDPI embutidos); libpcap0.8 em runtime.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*

# nfstream FIXO: D1, D2 e D3 foram extraídos com a 6.6.0; uma versão nova mudaria as features.
# (A imagem existente não precisa ser refeita por causa desta linha.)
RUN pip install --no-cache-dir nfstream==6.6.0 pandas

# Os scripts processing/ do repo são montados em /proc-scripts; pcaps/labels em /work.
CMD ["/bin/bash"]
