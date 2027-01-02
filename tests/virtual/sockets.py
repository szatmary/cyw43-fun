"""Runs a Python program whose sockets are in the network of virtual boards:  python tests/virtual/sockets.py program.py ...
air.py does that, with the folder of the air in CYW_AIR. The PC has the address 192.0.2.2 there. Its sockets are ordinary ones of
127.0.0.1. Here they only learn the addresses of that network, and how to reach a board: TCP through a SOCKS 5 proxy, which
knows from which port it is asked, UDP through a port that stands for the one of the board."""
import contextlib, errno, os, pathlib, runpy, signal, socket, struct, sys, threading
from control import Control
from network import LOOPBACK, NAMES, PC, PREFIX

FOLDER = os.environ["CYW_AIR"]
Real = socket.socket
control, lock, boards = Control(FOLDER), threading.Lock(), {}  # boards: {real UDP port: (ip, port)}


def ask(command, **values):
    with lock:
        return control.ask(command, **values)


def is_board(address):
    return address[0].startswith(PREFIX) and address[0] != PC


def here(address):
    """An address of the PC as the real one. There are no others, so nothing leaves the PC"""
    if address[0] not in (PC, LOOPBACK, "localhost", ""):
        raise OSError(errno.ENETUNREACH, "%s is not in the network of the virtual boards" % address[0])
    return (LOOPBACK, *address[1:])


def only_known(look_up):
    def known(host, *a, **more):
        name = host.decode() if isinstance(host, bytes) else host
        if name and name not in NAMES and name != "localhost" and not name.replace(".", "").replace(":", "").isdigit() and name != "::1":
            raise socket.gaierror(socket.EAI_NONAME, "%s is not known to the virtual boards" % name)
        return look_up(NAMES.get(name, host), *a, **more)
    return known


class Socket(Real):
    me = other = held = None  # me, other: addresses in the network of the boards. held: a port below 1024
    window = None  # bytes. A Mac ignores SO_RCVBUF between two sockets of its own, so the gateway has to know what was read
    ports = None  # {(ip, port) of a board: real port}

    def virtual(s):
        return s.family == socket.AF_INET

    def bind(s, address):
        if not s.virtual() or address[0] not in (PC, "", "0.0.0.0"):
            return super().bind(address)
        if not 0 < address[1] < 1024:
            super().bind((LOOPBACK, address[1]))
        else:  # the real one may be in use, and is open to other devices
            if not super().getsockname()[1]:  # else this is another try
                super().bind((LOOPBACK, 0))
            held = Control(FOLDER)
            if not held.ask("bind", kind=s.kind(), port=address[1], real=super().getsockname()[1])["free"]:
                held.close()
                raise OSError(errno.EADDRINUSE, os.strerror(errno.EADDRINUSE))
            s.held = held
        s.me = address[0] or "0.0.0.0", address[1] or super().getsockname()[1]

    def setsockopt(s, level, name, value, *rest):
        super().setsockopt(level, name, value, *rest)
        if (level, name) == (socket.SOL_SOCKET, socket.SO_RCVBUF) and s.virtual() and s.kind() == "tcp" and s.me:
            s.window = value
            ask("window", port=s.me[1], bytes=value)

    def was_read(s, size):
        if s.window and s.other and size:
            ask("read", board=s.other, bytes=size)

    def recv(s, *a):
        data = super().recv(*a)
        s.was_read(len(data))
        return data

    def recv_into(s, *a):
        size = super().recv_into(*a)
        s.was_read(size)
        return size

    def kind(s):
        return "udp" if s.type == socket.SOCK_DGRAM else "tcp"

    def close(s):
        super().close()
        if s.held:
            s.held.close()
            s.held = None

    def connect(s, address):
        if not s.virtual() or not is_board(address):
            super().connect(here(address) if s.virtual() else address)
            if s.virtual() and address[0] == PC:
                s.me, s.other = (PC, super().getsockname()[1]), address
            return
        if s.type == socket.SOCK_DGRAM:
            super().connect((LOOPBACK, s.port_of(address)))
        else:
            s.connect_board(address)
        s.me, s.other = (PC, super().getsockname()[1]), tuple(address)

    def connect_board(s, address):
        if s.gettimeout() == 0:
            raise NotImplementedError("connect() to a virtual board on a socket that does not wait")
        super().connect((LOOPBACK, ask("proxy")["port"]))
        s.sendall(b"\5\1\0" + b"\5\1\0\1" + socket.inet_aton(address[0]) + struct.pack(">H", address[1]))
        answer = b""
        while len(answer) < 12:
            part = s.recv(12 - len(answer))
            if not part:
                raise ConnectionResetError(errno.ECONNRESET, "the gateway has closed")
            answer += part
        if answer[3]:
            e = errno.ECONNREFUSED if answer[3] == 5 else errno.ETIMEDOUT
            raise OSError(e, os.strerror(e))

    def connect_ex(s, address):
        if not s.virtual() or not is_board(address):
            return super().connect_ex(here(address) if s.virtual() else address)
        try:
            s.connect(address)
        except TimeoutError:
            return errno.ETIMEDOUT
        except OSError as e:
            return e.errno
        return 0

    def port_of(s, address):
        """The port here that stands for a UDP port of a board"""
        if not s.me:
            s.bind((PC, 0))
        s.ports = s.ports or {}
        if address not in s.ports:
            s.ports[address] = ask("port", ip=address[0], port=address[1], pc_port=s.me[1])["real"]
        return s.ports[address]

    def sendto(s, data, *rest):
        address = rest[-1]
        if s.virtual():
            address = (LOOPBACK, s.port_of(address)) if is_board(address) else here(address)
        return super().sendto(data, *rest[:-1], address)

    def recvfrom(s, *sizes):
        data, address = super().recvfrom(*sizes)
        if s.virtual() and s.type == socket.SOCK_DGRAM:
            address = s.source(address)
        return data, address

    def source(s, address):
        if address[0] != LOOPBACK:
            return address
        if address[1] not in boards:
            if board := ask("who", kind=s.kind(), port=address[1])["board"]:
                if s.type != socket.SOCK_DGRAM:  # the port may be that of another connection soon
                    return tuple(board)
                boards[address[1]] = tuple(board)
        return boards.get(address[1], address) if s.type == socket.SOCK_DGRAM else address

    def accept(s):
        fd, address = s._accept()
        c = Socket(s.family, s.type, s.proto, fileno=fd)
        if socket.getdefaulttimeout() is None and s.gettimeout():
            c.setblocking(True)
        if s.virtual() and (board := s.source(address)) != address:
            c.window = s.window
            c.me, c.other = (PC, s.me[1] if s.me else super().getsockname()[1]), board
            address = board
        return c, address

    def getsockname(s):
        return s.me or super().getsockname()

    def getpeername(s):
        return s.other if s.other and super().getpeername() else super().getpeername()


def watch_air():
    """Without it the program must end, or it would look for its board where the next run has one"""
    end = Control(FOLDER)
    end.s.settimeout(None)
    with contextlib.suppress(OSError):
        end.s.recv(1)
    print("the air has gone", file=sys.stderr, flush=True)
    os.kill(os.getpid(), signal.SIGTERM)


def main():
    program = sys.argv[1]
    threading.Thread(target=watch_air, daemon=True).start()
    socket.socket = socket.SocketType = Socket
    for name in "getaddrinfo", "gethostbyname":
        setattr(socket, name, only_known(getattr(socket, name)))
    sys.argv = sys.argv[1:]
    sys.path[0] = str(pathlib.Path(program).resolve().parent)
    runpy.run_path(program, run_name="__main__")


if __name__ == "__main__":
    main()
