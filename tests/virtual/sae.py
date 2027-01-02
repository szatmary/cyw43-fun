"""SAE of WPA3 with group 19, written from IEEE 802.11 (12.4) and RFC 9380 with Python's own numbers. It shares nothing with
firmware/wifi/sae.c, so that tests can compare the two. Slow, and its time tells the password: only for tests."""
import hashlib
import hmac
import secrets
import struct

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GROUP = struct.pack("<H", 19)
BY_HASH, WANTS_TOKEN = 126, 76
REJECTED, TOKEN = 92, 93


def mac(key, *data):
    return hmac.new(key, b"".join(data), hashlib.sha256).digest()


def kdf(key, label, context, size):
    out = b"".join(mac(key, struct.pack("<H", i), label, context, struct.pack("<H", size * 8)) for i in range(1, size // 32 + 2))
    return out[:size]


def number(data):
    return int.from_bytes(data, "big")


def raw(*values):
    return b"".join(v.to_bytes(32, "big") for v in values)


def side(x):  # y^2
    return (x**3 - 3 * x + B) % P


def root(a):
    r = pow(a, (P + 1) // 4, P)
    return r if r * r % P == a else None


def add(a, b):  # None = the point at infinity
    if not a or not b:
        return a or b
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    k = (3 * a[0] ** 2 - 3) * pow(2 * a[1], -1, P) if a == b else (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
    x = (k * k - a[0] - b[0]) % P
    return x, (k * (a[0] - x) - a[1]) % P


def multiply(n, a):
    to = None
    while n:
        if n & 1:
            to = add(to, a)
        a, n = add(a, a), n >> 1
    return to


def point(data):
    p = number(data[:32]), number(data[32:64])
    assert max(p) < P and side(p[0]) == p[1] ** 2 % P, "not on the curve"
    return p


def swu(u):  # RFC 9380, 6.6.2
    z = P - 10
    t = (z * z * pow(u, 4, P) + z * u * u) % P
    x = B * pow(3, -1, P) * (1 + pow(t, -1, P)) % P if t else B * pow(-3 * z, -1, P) % P
    if root(side(x)) is None:
        x = z * u * u * x % P
    y = root(side(x))
    return x, y if y % 2 == u % 2 else P - y


def expand(key, info, size):
    out = last = b""
    while len(out) < size:
        last = mac(key, last, info, bytes([len(out) // 32 + 1]))
        out += last
    return out[:size]


def hashed(name, password):  # PT
    key = mac(name, password)
    return add(*(swu(number(expand(key, b"SAE Hash to Element u%d P%d" % (i, i), 48)) % P) for i in (1, 2)))


def by_hash_of(point, a, b):  # PWE of PT
    return multiply(number(mac(bytes(32), max(a, b), min(a, b))) % (N - 1) + 1, point)


def by_hash(name, password, a, b):
    return by_hash_of(hashed(name, password), a, b)


def by_hunt(password, a, b):
    for i in range(1, 256):
        seed = mac(max(a, b) + min(a, b), password, bytes([i]))
        x = number(kdf(seed, b"SAE Hunting and Pecking", raw(P), 32))
        y = root(side(x)) if x < P else None
        if y is not None:
            return x, y if y % 2 == seed[-1] % 2 else P - y


def element(kind, data):
    return bytes([255, 1 + len(data), kind]) + data


class Sae:
    """One side of a handshake. commit() and confirm() are what stands behind the first 6 bytes of a frame"""

    def __init__(s, password, element, by_hash, draw=lambda: 2 + secrets.randbelow(N - 2)):
        s.element, s.by_hash, s.sent = element, by_hash, 0
        s.number, hide = draw(), draw()
        s.scalar = (s.number + hide) % N
        x, y = multiply(hide, element)
        s.mine = raw(s.scalar, x, P - y)

    def commit(s, token=b"", rejected=b""):
        if not s.by_hash:
            return GROUP + token + s.mine
        return GROUP + s.mine + (element(REJECTED, rejected) if rejected else b"") + (element(TOKEN, token) if token else b"")

    def take_commit(s, data, rejected=b""):
        assert data[:2] == GROUP
        s.theirs = data[2:98]
        scalar = number(s.theirs[:32])
        assert 1 < scalar < N
        shared = multiply(s.number, add(multiply(scalar, s.element), point(s.theirs[32:])))
        total = raw((scalar + s.scalar) % N)
        keys = kdf(mac(rejected or bytes(32), raw(shared[0])), b"SAE KCK and PMK", total, 64)
        s.kck, s.pmk, s.pmkid = keys[:32], keys[32:], total[:16]

    def proof(s, count, first, second):
        count = struct.pack("<H", count)
        return count + mac(s.kck, count, first, second)

    def confirm(s):
        s.sent += 1
        return s.proof(s.sent, s.mine, s.theirs)

    def proved(s, data):
        return data[:34] == s.proof(struct.unpack("<H", data[:2])[0], s.theirs, s.mine)
