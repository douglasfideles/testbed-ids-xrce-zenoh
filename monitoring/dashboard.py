#!/usr/bin/env python3
# =====================================================================
# Dashboard web do testbed D1 — roda NO RASPBERRY (.101), 100% offline.
#
# Serve uma página em http://192.168.0.101:8080 pra acompanhar o andamento:
# captura, HD, saúde elétrica, throughput ao vivo, 6 nós ESP32 e qual ATAQUE
# está ativo agora (detectado pelo próprio tráfego — sem chamada de rede extra
# entre as placas, pra NÃO sujar o pcap). Leve e SÓ-LEITURA.
#
# Acesse do PC do pesquisador (192.168.0.100) — esse IP é EXCLUÍDO da captura,
# então abrir o dashboard não contamina o dataset.
#
# Rodar: sudo python3 dashboard.py   (precisa de root p/ o tcpdump do censo)
# Serviço: monitoring/testbed-dashboard.service
# =====================================================================
import json, os, subprocess, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

PORT = 8080
IFACE = "eth0"   # Pi cabeado (wlan0 desligado) — captura/censo no eth0
PCAP_DIR = "/mnt/capture/pcaps"
ARCHIVE_DIR = "/mnt/capture/run1-parcial"   # arquivo do run#1 (download no dashboard)
NODES = {  # ip -> rótulo
    # run4 (01/11): placa do zenoh-3 regravada como xrce-2 em .109; zenoh-2 em .104
    "192.168.0.103": "xrce-1", "192.168.0.105": "xrce-3", "192.168.0.109": "xrce-2",
    "192.168.0.107": "zenoh-1", "192.168.0.104": "zenoh-2",
}
ATTACKER = "192.168.0.102"
CENSUS_EVERY = 15          # s entre censos (tcpdump curto)
CENSUS_SECS = 3            # duração de cada censo

STATE = {"nodes": {}, "conn": [], "attack": {"active": False, "kind": "—", "pps": 0},
         "census_ts": 0, "iface_hist": []}
LOCK = threading.Lock()

def sh(cmd, timeout=6):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True,
                              timeout=timeout).stdout.strip()
    except Exception:
        return ""

def iface_counters():
    base = "/sys/class/net/%s/statistics" % IFACE
    try:
        rp = int(open(base + "/rx_packets").read()); rb = int(open(base + "/rx_bytes").read())
        tp = int(open(base + "/tx_packets").read()); tb = int(open(base + "/tx_bytes").read())
        return rp + tp, rb + tb
    except Exception:
        return 0, 0

def nic_drops():
    """Perdas no NIC/driver = pacotes que NÃO entram no pcap (integridade da captura)."""
    base = "/sys/class/net/%s/statistics" % IFACE
    tot = 0
    for f in ("rx_dropped", "rx_missed_errors", "rx_fifo_errors"):
        try:
            tot += int(open(base + "/" + f).read())
        except Exception:
            pass
    return tot

def census_loop():
    """Censo periódico: 1 tcpdump curto classifica nós vivos + ataque atual."""
    flt = ("host %s or udp port 8888 or tcp port 7447 or dst net 224.0.0.0/4" % ATTACKER)
    while True:
        lines = sh("timeout %d tcpdump -i %s -nn -s 64 -c 4000 '%s' 2>/dev/null"
                   % (CENSUS_SECS, IFACE, flt), timeout=CENSUS_SECS + 4).splitlines()
        nodes = {ip: 0 for ip in NODES}
        atk = {"8888": 0, "7447": 0, "arp_req": 0, "arp_rep": 0, "disc": 0, "scan": 0}
        for ln in lines:
            for ip in NODES:
                if (" " + ip + ".") in ln and ln.find(ip) < ln.find(">") if ">" in ln else False:
                    nodes[ip] += 1
            # tráfego do atacante
            src102 = (" " + ATTACKER + ".") in ln and ">" in ln and ln.find(ATTACKER) < ln.find(">")
            if "ARP" in ln:
                if "Request" in ln and ATTACKER in ln: atk["arp_req"] += 1
                elif "Reply" in ln and ATTACKER in ln: atk["arp_rep"] += 1
            elif src102:
                if "239.255.0.1.7400" in ln or "224.0.0.224.7446" in ln: atk["disc"] += 1
                elif ".8888:" in ln or ".8888 " in ln: atk["8888"] += 1
                elif ".7447:" in ln or ".7447 " in ln or "Flags [S]" in ln: atk["7447"] += 1
                else: atk["scan"] += 1
            elif ("239.255.0.1.7400" in ln) or ("224.0.0.224.7446" in ln):
                atk["disc"] += 1
        # classifica o ataque dominante
        kind, active, pps = "—", False, 0
        dom = max(atk, key=atk.get)
        if atk[dom] > 5:
            active = True; pps = round(atk[dom] / CENSUS_SECS)
            kind = {"8888": "DoS/Fuzzing (UDP 8888)", "7447": "DoS/Scan (TCP 7447)",
                    "arp_req": "Recon/Scan (ARP sweep)", "arp_rep": "MitM (ARP spoof)",
                    "disc": "Discovery Flood (multicast)", "scan": "Port Scan"}.get(dom, dom)
        # Zenoh (TCP) emite poucos pacotes (batching) -> contagem de 3s dá falso-negativo.
        # Sinal de vida CONFIÁVEL = conexão TCP estabelecida no zenohd (:7447).
        conn_raw = sh("ss -tnH state established '( sport = :7447 )' 2>/dev/null")
        conn = [ip for ip in NODES if ip in conn_raw]
        with LOCK:
            STATE["nodes"] = nodes
            STATE["conn"] = conn
            STATE["attack"] = {"active": active, "kind": kind, "pps": pps}
            STATE["census_ts"] = time.time()
        time.sleep(max(1, CENSUS_EVERY - CENSUS_SECS))

def iface_loop():
    last = iface_counters(); lastt = time.time(); lastd = nic_drops()
    while True:
        time.sleep(2)
        p, b = iface_counters(); d = nic_drops(); now = time.time(); dt = now - lastt
        pps = round((p - last[0]) / dt) if dt > 0 else 0
        kbps = round((b - last[1]) / dt / 1024, 1) if dt > 0 else 0
        drate = max(0, round((d - lastd) / dt)) if dt > 0 else 0
        last, lastt, lastd = (p, b), now, d
        with LOCK:
            h = STATE["iface_hist"]; h.append({"pps": pps, "kbps": kbps})
            STATE["iface_hist"] = h[-90:]
            STATE["drops_total"] = d
            STATE["drops_rate"] = drate

def build_status():
    cap = sh("systemctl is-active testbed-capture") or "unknown"
    thr = sh("vcgencmd get_throttled") or "?"
    df = sh("df -BG --output=used,avail,pcent %s | tail -1" % PCAP_DIR).split()
    used, avail, pct = (df + ["?", "?", "?"])[:3]
    pcaps = []
    try:
        fs = sorted(f for f in os.listdir(PCAP_DIR) if f.endswith(".pcap"))
        tot = 0
        for f in fs:
            sz = os.path.getsize(os.path.join(PCAP_DIR, f)); tot += sz
            pcaps.append({"n": f, "mb": round(sz / 1e6, 1)})
        pcap_tot_mb = round(tot / 1e6, 1)
    except Exception:
        pcap_tot_mb = 0
    xa = sh("systemctl is-active xrce-agent"); zd = sh("systemctl is-active zenohd")
    with LOCK:
        st = json.loads(json.dumps(STATE))  # cópia
    # vivo = pacotes no censo (XRCE/UDP, ~9/s) OU conexão TCP estabelecida (Zenoh)
    conn = set(st.get("conn", []))
    alive = {NODES[ip]: (st["nodes"].get(ip, 0) > 0 or ip in conn) for ip in NODES}
    return {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
        "capture": cap, "throttled": thr, "throttled_ok": thr.endswith("0x0"),
        "hd": {"used": used, "avail": avail, "pct": pct},
        "pcaps_n": len(pcaps), "pcaps_mb": pcap_tot_mb, "pcaps_last": pcaps[-6:],
        "pcaps_all": pcaps, "pcap_active": (pcaps[-1]["n"] if pcaps else None),
        "archive": ([{"n": f, "mb": round(os.path.getsize(os.path.join(ARCHIVE_DIR, f)) / 1e6, 1)}
                     for f in sorted(os.listdir(ARCHIVE_DIR)) if f.endswith(".pcap")]
                    if os.path.isdir(ARCHIVE_DIR) else []),
        "brokers": {"xrce-agent": xa, "zenohd": zd},
        "nodes": alive, "attack": st["attack"],
        "census_age": round(time.time() - st["census_ts"]) if st["census_ts"] else None,
        "iface_hist": st["iface_hist"],
        "drops_total": st.get("drops_total", 0), "drops_rate": st.get("drops_rate", 0),
    }

HTML = r"""<!doctype html><html lang="pt-br"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Testbed D1</title>
<style>
:root{--bg:#0e1116;--card:#171c24;--bd:#263040;--fg:#e6edf3;--mut:#8b98a9;--ok:#2ea043;--bad:#e5534b;--warn:#d29922;--atk:#f85149;--acc:#2f81f7}
@media(prefers-color-scheme:light){:root{--bg:#f4f6f9;--card:#fff;--bd:#dde3ea;--fg:#1b2430;--mut:#5a6775}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif;padding:16px}
h1{font-size:18px;margin:0 0 2px}.sub{color:var(--mut);font-size:12px;margin-bottom:14px}
.grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(170px,1fr))}
.card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:14px}
.k{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.v{font-size:22px;font-weight:650;margin-top:3px}.v small{font-size:13px;color:var(--mut);font-weight:400}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:600}
.on{background:rgba(46,160,67,.16);color:var(--ok)}.off{background:rgba(229,83,75,.16);color:var(--bad)}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:7px;vertical-align:middle}
.nodes{display:flex;flex-wrap:wrap;gap:10px}.node{background:var(--card);border:1px solid var(--bd);border-radius:9px;padding:8px 11px;font-size:13px}
.banner{border-radius:12px;padding:12px 16px;margin:12px 0;font-weight:600;border:1px solid var(--bd)}
.banner.calm{background:rgba(46,160,67,.1);color:var(--ok)}.banner.atk{background:rgba(248,81,73,.13);color:var(--atk);border-color:var(--atk)}
canvas{width:100%;height:60px;display:block}
table{width:100%;border-collapse:collapse;font-size:13px}td{padding:3px 0;color:var(--mut)}td:last-child{text-align:right;color:var(--fg)}
.foot{color:var(--mut);font-size:11px;margin-top:14px}
</style></head><body>
<h1>🛰️ Testbed D1 — monitor</h1><div class="sub" id="ts">conectando…</div>
<div id="banner" class="banner calm">—</div>
<div class="card" style="margin-bottom:12px"><div class="k">Throughput wlan0 (ao vivo)</div>
<div class="v" id="tp">— <small>pkt/s</small></div><canvas id="spark" width="600" height="60"></canvas></div>
<div class="grid">
 <div class="card"><div class="k">Captura</div><div class="v" id="cap">—</div></div>
 <div class="card"><div class="k">HD /mnt/capture</div><div class="v" id="hd">—</div></div>
 <div class="card"><div class="k">Saúde elétrica</div><div class="v" id="thr">—</div></div>
 <div class="card"><div class="k">Perdas captura (NIC)</div><div class="v" id="drops">—</div></div>
 <div class="card"><div class="k">pcaps gravados</div><div class="v" id="pc">—</div></div>
 <div class="card"><div class="k">Brokers</div><div class="v" id="br" style="font-size:15px">—</div></div>
</div>
<h3 style="margin:16px 0 8px">Nós ESP32</h3><div class="nodes" id="nodes">—</div>
<h3 style="margin:16px 0 8px">Downloads (pcaps)</h3>
<div class="card"><table id="dls"><tbody><tr><td>—</td></tr></tbody></table>
<div class="sub" style="margin-top:8px">O arquivo <b>ativo</b> (em gravação) aparece marcado — baixe os fechados.
Rótulos ficam no Orange: <code>scp -i ~/.ssh/orange_zero2w douglorange@192.168.0.102:~/attacks/labels-*.csv .</code></div></div>
<h3 style="margin:16px 0 8px">Arquivo — run#1 (parcial, ~7h)</h3>
<div class="card"><table id="arch"><tbody><tr><td>—</td></tr></tbody></table></div>
<div class="foot" id="foot"></div>
<script>
const H=[];
function dot(ok){return '<span class="dot" style="background:'+(ok?'var(--ok)':'var(--bad)')+'"></span>'}
function draw(hist){const c=document.getElementById('spark'),x=c.getContext('2d');const W=c.width,Hh=c.height;
 x.clearRect(0,0,W,Hh);if(!hist.length)return;const m=Math.max(10,...hist.map(h=>h.pps));
 x.strokeStyle=getComputedStyle(document.documentElement).getPropertyValue('--acc');x.lineWidth=2;x.beginPath();
 hist.forEach((h,i)=>{const px=i/(hist.length-1||1)*W,py=Hh-(h.pps/m)*(Hh-6)-3;i?x.lineTo(px,py):x.moveTo(px,py)});x.stroke();}
async function tick(){try{const r=await fetch('/status',{cache:'no-store'});const s=await r.json();
 document.getElementById('ts').textContent='atualizado '+s.ts+(s.census_age!=null?' · censo há '+s.census_age+'s':'');
 const b=document.getElementById('banner');
 if(s.attack.active){b.className='banner atk';b.textContent='⚠ ATAQUE ATIVO: '+s.attack.kind+' (~'+s.attack.pps+' pkt/s)';}
 else{b.className='banner calm';b.textContent='✓ Tráfego normal (benigno) — nenhum ataque detectado';}
 const cap=s.capture==='active';
 document.getElementById('cap').innerHTML='<span class="pill '+(cap?'on':'off')+'">'+(cap?'CAPTURANDO':s.capture.toUpperCase())+'</span>';
 document.getElementById('hd').innerHTML=s.hd.avail+' <small>livre ('+s.hd.pct+' usado)</small>';
 document.getElementById('thr').innerHTML='<span class="pill '+(s.throttled_ok?'on':'off')+'">'+(s.throttled_ok?'OK':s.throttled)+'</span>';
 const dok=(s.drops_rate||0)===0;
 document.getElementById('drops').innerHTML='<span class="pill '+(dok?'on':'off')+'">'+(dok?'0 (ok)':(s.drops_rate+'/s'))+'</span> <small>tot '+(s.drops_total||0)+'</small>';
 document.getElementById('pc').innerHTML=s.pcaps_n+' <small>arq · '+(s.pcaps_mb>1024?(s.pcaps_mb/1024).toFixed(1)+' GB':s.pcaps_mb+' MB')+'</small>';
 document.getElementById('br').innerHTML=dot(s.brokers['xrce-agent']==='active')+'xrce-agent '+dot(s.brokers['zenohd']==='active')+'zenohd';
 document.getElementById('nodes').innerHTML=Object.entries(s.nodes).map(([n,ok])=>'<div class="node">'+dot(ok)+n+'</div>').join('');
 const dls=(s.pcaps_all||[]).slice().reverse().map(p=>{const act=(s.capture==='active')&&(p.n===s.pcap_active);
   const mb=p.mb>1024?(p.mb/1024).toFixed(2)+' GB':p.mb+' MB';
   return '<tr><td>'+(act?'<span class="pill off">ativo</span> ':'<a href="/download?f='+encodeURIComponent(p.n)+'">⬇ '+p.n+'</a>')+'</td><td>'+mb+'</td></tr>';}).join('');
 document.getElementById('dls').innerHTML='<tbody>'+(dls||'<tr><td>sem pcaps ainda</td></tr>')+'</tbody>';
 const ar=(s.archive||[]).slice().reverse().map(p=>{const mb=p.mb>1024?(p.mb/1024).toFixed(2)+' GB':p.mb+' MB';
   return '<tr><td><a href="/download?f='+encodeURIComponent(p.n)+'&d=archive">⬇ '+p.n+'</a></td><td>'+mb+'</td></tr>';}).join('');
 document.getElementById('arch').innerHTML='<tbody>'+(ar||'<tr><td>vazio</td></tr>')+'</tbody>';
 const last=s.iface_hist[s.iface_hist.length-1];
 document.getElementById('tp').innerHTML=(last?last.pps:0)+' <small>pkt/s · '+(last?last.kbps:0)+' KB/s</small>';
 draw(s.iface_hist);
 document.getElementById('foot').textContent='Pi .101 · dashboard read-only · acesse do PC (.100, excluído da captura).';
 }catch(e){document.getElementById('ts').textContent='sem resposta do servidor…';}}
tick();setInterval(tick,3000);
</script></body></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path.startswith("/status"):
            body = json.dumps(build_status()).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        elif self.path.startswith("/download?"):
            q = parse_qs(urlparse(self.path).query)
            fn = (q.get("f") or [""])[0]
            base = {"pcaps": PCAP_DIR, "archive": ARCHIVE_DIR}.get((q.get("d") or ["pcaps"])[0], PCAP_DIR)
            # segurança: só basename de um .pcap REAL do diretório escolhido (sem travessia)
            if "/" in fn or ".." in fn or not os.path.isdir(base) or fn not in set(os.listdir(base)):
                self.send_response(404); self.end_headers(); self.wfile.write(b"nao encontrado"); return
            path = os.path.join(base, fn); sz = os.path.getsize(path)
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.tcpdump.pcap")
            self.send_header("Content-Disposition", 'attachment; filename="%s"' % fn)
            self.send_header("Content-Length", str(sz)); self.end_headers()
            with open(path, "rb") as f:
                while True:
                    chunk = f.read(1 << 16)
                    if not chunk: break
                    try: self.wfile.write(chunk)
                    except (BrokenPipeError, ConnectionResetError): break
        else:
            body = HTML.encode()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

if __name__ == "__main__":
    threading.Thread(target=census_loop, daemon=True).start()
    threading.Thread(target=iface_loop, daemon=True).start()
    print("Dashboard em http://0.0.0.0:%d" % PORT)
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
