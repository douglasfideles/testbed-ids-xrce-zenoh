# Traces benignos — Edge-IIoTset (DHT11)

Fonte: **Edge-IIoTset** (Ferrag et al., *IEEE Access*, 2022), arquivo `Temperature_and_Humidity`
(sensor DHT11, tráfego **NORMAL/benigno**). Payload MQTT `"<temp> <umidade>\r\n"` decodificado,
dedup de leituras consecutivas iguais. A série real (~6600 leituras distintas, ~53h) foi fatiada
em **4 janelas temporais distintas** → `node1..4` (valores reais e diversos por nó).

Cada `nodeN.csv` tem `temperature,humidity` (1500 amostras). O firmware faz **replay com loop**
(`idx = seq % 1500`), com **timing periódico + jitter ±40ms semeado por node_id** (reprodutível).

**Para o IoTZoo (D2) espelhar 1:1:** use o MESMO CSV por nó e a MESMA regra de jitter
(base 100ms, ±40ms uniforme, PRNG xorshift semeado por node_id — ver firmware).
