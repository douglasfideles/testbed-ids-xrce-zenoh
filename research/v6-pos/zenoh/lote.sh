#!/bin/bash
# Roda vários passos do run.sh dentro de UM flock da fila comum.
cd /root/analise/v6-abertura/pos/st2/zenoh
flock /tmp/st2.lock env NOLOCK=1 ./run.sh "$@"
