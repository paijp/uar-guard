# uar-guard selftest: perform one watched transition, harmlessly (no
# exploit; the sockets only talk to 127.0.0.1).
#   python3 selftest.py 143204 | 143204b | 143466
# Exit status: 0 the call went through, 10 it was refused with EPERM.
import ctypes, errno, os, socket, struct, sys

libc = ctypes.CDLL(None, use_errno=True)


def refused(e):
    return isinstance(e, OSError) and e.errno == errno.EPERM


def run(case):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    if case == "143204":
        # connect(), connect(AF_UNSPEC) (disconnect), then listen()
        s = socket.socket()
        s.connect(srv.getsockname())
        libc.connect(s.fileno(), struct.pack("H", 0) + b"\0" * 14, 16)
        try:
            s.listen()
        except OSError as e:
            if refused(e):
                raise   # otherwise EINVAL: a fixed kernel refuses it by itself
    elif case == "143204b":
        # listen(), shutdown() (disconnects the listener), then connect()
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen()
        s.shutdown(socket.SHUT_RDWR)
        try:
            s.connect(srv.getsockname())
        except OSError as e:
            if refused(e):
                raise
    elif case == "143466":
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        try:
            s.setsockopt(41, 1, 2)  # SOL_IPV6, IPV6_ADDRFORM, AF_INET
        except OSError as e:
            if refused(e):
                raise   # otherwise ENOTCONN: the call reached the kernel
    else:
        sys.exit(2)


try:
    run(sys.argv[1])
except OSError as e:
    if refused(e):
        sys.exit(10)
    raise
