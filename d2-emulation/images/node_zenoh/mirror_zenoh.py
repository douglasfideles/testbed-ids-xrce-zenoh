#!/usr/bin/env python3
# =====================================================================
# Nó Zenoh EMULADO (D2) — espelho 1:1 do firmware esp32-zenoh do D1.
#
# Reproduz EXATAMENTE o nó físico:
#   - payload PACKED <IIQff> = {node_id, seq, timestamp_us, temperature, humidity}
#   - keyexpr "testbed/telemetry", modo client -> zenohd (router) por TCP 7447
#   - cadência base 100 ms ± jitter 40 ms por xorshift SEMEADO por node_id
#     (mesmo algoritmo/semente do firmware: jprng = node_id*2654435761)
#   - valores do trace REAL Edge-IIoTset (nodeN.csv: temperature,humidity),
#     janela por node_id, ciclando por seq % len
# zenoh-pico 1.10.1 no D1  <->  eclipse-zenoh 1.10.1 aqui (wire-compatível).
# =====================================================================
import os, csv, struct, time, sys
import zenoh

NODE_ID = int(os.environ.get("NODE_ID", "1"))
ROUTER  = os.environ.get("ROUTER_IP", "10.0.0.101")
PORT    = int(os.environ.get("ZENOH_PORT", "7447"))
PERIOD  = int(os.environ.get("PERIOD_MS", "100"))
JIT     = int(os.environ.get("JITTER_MS", "40"))
KEYEXPR = os.environ.get("KEYEXPR", "testbed/telemetry")
TRACE   = os.environ.get("TRACE", "/trace.csv")

MASK = 0xFFFFFFFF

# --- trace real (temperature,humidity) ---
rows = []
with open(TRACE) as f:
    rd = csv.reader(f)
    next(rd, None)  # cabeçalho
    for line in rd:
        if len(line) >= 2:
            rows.append((float(line[0]), float(line[1])))
if not rows:
    sys.exit("trace vazio: %s" % TRACE)
LEN = len(rows)

# --- jitter DETERMINÍSTICO: xorshift32 semeado por node_id (idêntico ao firmware) ---
_state = (NODE_ID * 2654435761) & MASK
if _state == 0:
    _state = 1
def jitter_period_s():
    global _state
    x = _state
    x ^= (x << 13) & MASK
    x ^= (x >> 17)
    x ^= (x << 5) & MASK
    _state = x & MASK
    off = (_state % (2 * JIT + 1)) - JIT   # [-J, +J]
    ms = PERIOD + off
    if ms < 10:
        ms = 10
    return ms / 1000.0

def open_session():
    while True:
        conf = zenoh.Config()
        conf.insert_json5("mode", '"client"')
        conf.insert_json5("connect/endpoints", '["tcp/%s:%d"]' % (ROUTER, PORT))
        try:
            return zenoh.open(conf)
        except Exception as e:
            print("[zenoh node %d] z_open falhou (%s); retry 2s" % (NODE_ID, e), flush=True)
            time.sleep(2)

def main():
    print("[zenoh node %d] router=tcp/%s:%d key=%s trace=%s(%d) period=%dms jit=%dms"
          % (NODE_ID, ROUTER, PORT, KEYEXPR, TRACE, LEN, PERIOD, JIT), flush=True)
    sess = open_session()
    pub = sess.declare_publisher(KEYEXPR)
    print("[zenoh node %d] publisher declarado — online" % NODE_ID, flush=True)
    seq = 0
    while True:
        temp, hum = rows[seq % LEN]
        payload = struct.pack("<IIQff", NODE_ID & MASK, seq & MASK,
                              int(time.time() * 1e6), temp, hum)
        try:
            pub.put(payload)
        except Exception as e:
            print("[zenoh node %d] put falhou (%s); reabrindo sessão" % (NODE_ID, e), flush=True)
            try:
                sess.close()
            except Exception:
                pass
            sess = open_session()
            pub = sess.declare_publisher(KEYEXPR)
        seq += 1
        time.sleep(jitter_period_s())

if __name__ == "__main__":
    main()
