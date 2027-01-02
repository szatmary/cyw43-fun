"""Certificates and servers for the tests of TLS: tls.py (a board) and tls_client_native.py (this PC). Needs openssl."""

import contextlib, hashlib, pathlib, socket, ssl, subprocess, threading

NAME = "board.test"

def openssl(*a, data=None):
    r = subprocess.run(["openssl", *map(str, a)], input=data, capture_output=True)
    assert not r.returncode, r.stderr.decode()
    return r.stdout


class Authority:
    def __init__(c, folder, name, kind):
        c.folder, c.name, c.serial = pathlib.Path(folder), name, 0
        c.pem, c.key = c.folder / (name + ".pem"), c.folder / (name + ".key")
        c.make_key(c.key, kind)
        openssl("req", "-x509", "-new", "-key", c.key, "-out", c.pem, "-days", 3650, "-subj", "/CN=Test root " + name,
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")

    @staticmethod
    def make_key(path, kind):
        alg, opt = ("RSA", "rsa_keygen_bits:" + kind[3:]) if kind[:3] == "rsa" else ("EC", "ec_paramgen_curve:" + kind)
        openssl("genpkey", "-algorithm", alg, "-pkeyopt", opt, "-out", path)

    def server(c, kind="P-256", name=NAME, start="20250101000000Z", end="20400101000000Z", intermediate=None, extensions=""):
        """A certificate for a server. Returns the files of the chain and of the key"""
        c.serial += 1
        at = c.folder / ("%s%d" % (c.name, c.serial))
        key, chain, ext = at.with_suffix(".key"), at.with_suffix(".pem"), at.with_suffix(".ext")
        c.make_key(key, kind)
        ca_pem, ca_key, more = c.pem, c.key, b""
        if intermediate:
            ca_key, ca_pem = at.with_suffix(".ik"), at.with_suffix(".ip")
            c.make_key(ca_key, intermediate)
            ext.write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n")
            request = openssl("req", "-new", "-key", ca_key, "-subj", "/CN=Test intermediate")
            openssl("x509", "-req", "-CA", c.pem, "-CAkey", c.key, "-not_before", "20250101000000Z",
                    "-not_after", "20400101000000Z", "-extfile", ext, "-out", ca_pem,
                    "-sha384", data=request)
            more = ca_pem.read_bytes()
        ext.write_text("subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\n" % name + extensions)
        request = openssl("req", "-new", "-key", key, "-subj", "/CN=server")
        openssl("x509", "-req", "-CA", ca_pem, "-CAkey", ca_key, "-not_before", start, "-not_after", end, "-extfile",
                ext, "-out", chain, data=request)
        chain.write_bytes(chain.read_bytes() + more)
        return chain, key

    @staticmethod
    def itself(at, kind="P-256", name=NAME, start="20250101000000Z", end="20400101000000Z"):
        """A certificate for a server that nobody else has signed. at: a path for the two files"""
        key, pem = at.with_suffix(".key"), at.with_suffix(".pem")
        Authority.make_key(key, kind)
        openssl("req", "-x509", "-new", "-key", key, "-out", pem, "-not_before", start, "-not_after", end, "-subj", "/CN=" + name,
                "-addext", "subjectAltName=DNS:" + name)
        return pem, key

    def root(c):
        """For the command "root" of the board: hash of the name, and the public key"""
        der = openssl("x509", "-in", c.pem, "-outform", "DER")

        def element(at):
            n, size = der[at + 1], 2
            if n & 128:
                size += n & 127
                n = int.from_bytes(der[at + 2 : at + size], "big")
            return at + size, at + size + n

        at = element(element(0)[0])[0]
        for _ in range(5):  # version, number, algorithm, issuer, dates
            at = element(at)[1]
        name = der[at : element(at)[1]]
        public = openssl("x509", "-in", c.pem, "-pubkey", "-noout")
        key = openssl("pkey", "-pubin", "-outform", "DER", data=public)
        return "%s %s" % (hashlib.sha256(name).hexdigest(), key.hex())


def key_hash(pem):
    """What cyw_tls_on_verify() gets"""
    public = openssl("x509", "-in", pem, "-pubkey", "-noout")
    return hashlib.sha256(openssl("pkey", "-pubin", "-outform", "DER", data=public)).hexdigest()


newest = ssl.TLSVersion.TLSv1_2  # of the servers


def context(files, ciphers=None, groups=None, tickets=True):
    """ciphers: a list of OpenSSL for TLS 1.2. With TLS 1.3 the cipher in it is the only one. tickets: of TLS 1.3, which are
    records after the handshake"""
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.maximum_version = newest
    c.load_cert_chain(*files)
    if not tickets:
        c.num_tickets = 0
    if ciphers and newest == ssl.TLSVersion.TLSv1_3:
        c.set_ciphersuites(next(suite for name, suite in (("CHACHA20", "TLS_CHACHA20_POLY1305_SHA256"), ("AES128", "TLS_AES_128_GCM_SHA256"),
                                                          ("AES256", "TLS_AES_256_GCM_SHA384")) if name in ciphers))
    elif ciphers:
        c.set_ciphers(ciphers)
    if groups:
        c.set_ecdh_curve(groups)
    return c


class Listener:
    """Calls serve(connection, number) in a thread for each connection"""

    def __init__(l, serve, tls=None):
        l.serve, l.tls, l.count, l.resumed, l.seen = serve, tls, 0, 0, []
        l.s = socket.create_server(("", 0), backlog=20)
        l.port = l.s.getsockname()[1]
        threading.Thread(target=l.run, daemon=True).start()

    def run(l):
        while True:
            try:
                c, _ = l.s.accept()
            except OSError:
                return
            l.count += 1
            threading.Thread(target=l.one, args=(c, l.count), daemon=True).start()

    def one(l, c, n):
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            with c:
                if l.tls:
                    with l.tls.wrap_socket(c, server_side=True) as t:
                        l.resumed += t.session_reused
                        l.cipher, l.version = t.cipher()[0], t.version()
                        l.serve(t, n)
                        l.seen.append("end")
                else:
                    l.serve(c, n)
                    l.seen.append("end")
        except (OSError, EOFError) as e:
            l.seen.append(repr(e))


def showing(port, chain):
    """In front of a server with TLS 1.2: in place of its certificate it shows that of `chain`. So the handshake is signed
    with another key"""
    end = "-----END CERTIFICATE-----"
    certificates = [ssl.PEM_cert_to_DER_cert(c + end) for c in chain.read_text().split(end)[:-1]]
    body = b"".join(len(c).to_bytes(3, "big") + c for c in certificates)
    message = b"\x0b" + (len(body) + 3).to_bytes(3, "big") + len(body).to_bytes(3, "big") + body

    def up(c, s):
        with contextlib.suppress(OSError):
            while d := c.recv(65536):
                s.sendall(d)
        with contextlib.suppress(OSError):
            s.shutdown(socket.SHUT_WR)

    def serve(c, n):
        with socket.create_connection(("127.0.0.1", port)) as s, s.makefile("rb") as f:
            threading.Thread(target=up, args=(c, s), daemon=True).start()
            through, waiting = False, b""
            while len(head := f.read(5)) == 5:
                data = f.read(int.from_bytes(head[3:], "big"))
                through |= head[0] != 22  # encrypted from here on
                if through:
                    c.sendall(head + data)
                    continue
                waiting += data
                while len(waiting) >= 4 and len(waiting) >= (size := 4 + int.from_bytes(waiting[1:4], "big")):
                    one, waiting = waiting[:size], waiting[size:]
                    one = message if one[0] == 11 else one
                    c.sendall(b"\x16\3\3" + len(one).to_bytes(2, "big") + one)
            c.shutdown(socket.SHUT_RDWR)  # close() alone does not end it while up() waits for it

    return Listener(serve)
