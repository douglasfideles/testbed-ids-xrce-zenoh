import ctypes, socket, time, sys
ctypes.CDLL(None).prctl(15, b"wmediumd", 0, 0, 0)   # PR_SET_NAME
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, int(sys.argv[1]))
s.bind((0, 0))
time.sleep(float(sys.argv[2]))
