# Laudo de Fidelidade — tráfego benigno D1 vs Edge-IIoTset real

**Data:** 2026-10-23 · **Escopo:** telemetria benigna dos nós ESP32 (XRCE-DDS e Zenoh)
contra a fonte real usada como trace.

## 1. Fonte real

Dataset **Edge-IIoTset** — Ferrag, M. A.; Friha, O.; Hamouda, D.; Maglaras, L.; Janicke, H.
*"Edge-IIoTset: A New Comprehensive Realistic Cyber Security Dataset of IoT and IIoT
Applications for Centralized and Federated Learning"*, **IEEE Access, 2022**.
Arquivo `Temperature_and_Humidity` (sensor **DHT11**, tráfego **normal/benigno**).
Payload MQTT ASCII `"<temp> <umidade>\r\n"`.

## 2. Como os nós geram o tráfego (D1)

- **Valores:** replay das leituras reais do Edge-IIoTset. A série (~6600 leituras distintas,
  após dedup consecutivo de ~83k publishes) foi fatiada em 4 janelas temporais → `node_id 1..4`
  (valores reais e **diversos por nó**). Firmware: `main/sensor_trace.h`; índice `seq % 1500`.
- **Cadência:** periódica base **100 ms** com **jitter ±40 ms** por PRNG xorshift **semeado por
  node_id** (determinístico → espelhável pelo IoTZoo/D2). `node_id` igual = mesmo dado e mesmo
  padrão de chegada nos dois protocolos.
- **Payload:** `{node_id(u32), seq(u32), timestamp_us(u64), temperature(f32), humidity(f32)}` = 24 B.

## 3. Metodologia da medição

- **Real:** intervalo entre publishes a partir de `frame.time` do CSV (tshark); distribuição de
  `temperature,humidity` do payload MQTT decodificado; fração de publishes em que o valor muda.
- **Nosso:** captura ao vivo de ~25 s via plugin REST do zenohd (SSE em `testbed/telemetry`),
  payload decodificado (`<IIQff`), intervalos por `timestamp_us` e distribuição de valores.

## 4. Resultados

| Aspecto | Real (Edge-IIoTset) | Nosso D1 (100 ms) | Fidelidade |
|---|---|---|---|
| Temperatura | 23.90 ±0.57 °C [22.4–24.9] | 23.28 ±0.52 °C [22.4–24.4] | **Alta** (mesma fonte) |
| Umidade | 75.02 ±1.03 % [72.4–76.7] | 73.90 ±0.94 % [72.4–76.0] | **Alta** |
| Taxa de publicação | ~1010 ms (≈1 Hz) | ~102 ms (≈9.8 Hz) | **Baixa** (~10× mais rápido) |
| Dinâmica (valor muda) | ~3.5% dos publishes (~29 s p/ mudar) | ~98% dos publishes | **Baixa** (~28× mais volátil) |

> Nota: a pequena diferença de média de valor é artefato da janela curta de captura ao vivo
> (um trecho das janelas), não um desvio do dado — o trace embutido **é** o dado real.

## 5. Interpretação (para texto/banca)

- **Fidelidade de VALOR: alta.** As leituras de temperatura/umidade são reais (Edge-IIoTset),
  com distribuição estatística equivalente à fonte.
- **Fidelidade de TEMPO/DINÂMICA: baixa.** A 100 ms, o testbed é um **amostrador de alta taxa
  de valores reais**, não um **replay do fluxo real**. O sensor real publica ~1×/s e repete o
  valor por ~29 s; o D1 publica ~10×/s trocando o valor quase todo publish.

**Decisão (registrada):** manter a cadência de **100 ms** (densidade alta de tráfego benigno,
útil para o IDS e para a análise de overhead de protocolo), **declarando** que a fidelidade é de
**valor** (alta), não de cadência/dinâmica temporal (baixa).

## 6. Reprodutibilidade (IoTZoo / D2)

Para o emulado espelhar o D1 1:1: usar os CSVs `nodeN.csv` (mesmos valores por nó) + a mesma
regra de cadência (base 100 ms, jitter ±40 ms uniforme, PRNG xorshift `seed = node_id*2654435761`).

## 7. Caminho para fidelidade temporal alta (trabalho futuro / opção)

Se desejada fidelidade temporal, substituir o gerador por **replay fiel do stream real**:
embutir, por nó, a sequência real de `(temperatura, umidade, Δt_para_o_próximo)` extraída do
capture (valores repetem como na realidade, ~1 Hz). Timing **e** valor passam a vir do dado real.
