#!/bin/bash
# Compila um wmediumd com o buffer de recepção do socket netlink aumentado (binário à parte;
# o /usr/bin/wmediumd original não é tocado).
set -e
SRC=/root/wmediumd; DST=/root/wmediumd-bigbuf
[ -d "$DST" ] || cp -a "$SRC" "$DST"
cd "$DST/wmediumd"
if ! grep -q "WMD_NL_RCVBUF" wmediumd.c; then
python3 - <<'PY'
p='wmediumd.c'; s=open(p).read()
old='''	ret = genl_connect(sock);
	if (ret < 0) {
		w_logf(ctx, LOG_ERR, "Error connecting netlink socket ret=%d\\n", ret);
		return -1;
	}
'''
new=old+'''
	/* WMD_NL_RCVBUF: o padrao da libnl e 32 KB (cabem ~14 quadros do hwsim); numa rajada o
	 * kernel descarta o quadro antes de ele chegar ao meio simulado. */
	{
		const char *e = getenv("WMD_NL_RCVBUF");
		int rb = e ? atoi(e) : 8 * 1024 * 1024;
		ret = nl_socket_set_buffer_size(sock, rb, 0);
		w_logf(ctx, LOG_NOTICE, "netlink rcvbuf pedido=%d ret=%d\\n", rb, ret);
	}
'''
assert s.count(old)==1, s.count(old)
open(p,'w').write(s.replace(old,new))
PY
fi
make 2>&1 | tail -5
install -m 755 wmediumd /usr/local/bin/wmediumd-bigbuf
ls -la /usr/local/bin/wmediumd-bigbuf /usr/bin/wmediumd; md5sum /usr/local/bin/wmediumd-bigbuf /usr/bin/wmediumd
