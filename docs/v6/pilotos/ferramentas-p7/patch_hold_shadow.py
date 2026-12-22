import sys
p = sys.argv[1]; s = open(p).read()
old = '''                "def srv(p):\\n"
                "    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\\n"
                "    s.bind(('0.0.0.0', p)); s.listen(1024)\\n"
                "    while True:\\n"
                "        c, _ = s.accept(); c.close()\\n"'''
new = '''                "def hold(c):\\n"
                "    try:\\n"
                "        while c.recv(4096): pass\\n"
                "    except Exception: pass\\n"
                "    c.close()\\n"
                "def srv(p):\\n"
                "    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\\n"
                "    s.bind(('0.0.0.0', p)); s.listen(1024)\\n"
                "    while True:\\n"
                "        c, _ = s.accept(); threading.Thread(target=hold, args=(c,), daemon=True).start()\\n"'''
assert s.count(old) == 1, "trecho não achado"
open(p, "w").write(s.replace(old, new)); print("ok")
