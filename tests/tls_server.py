"""Certificates and servers for the tests of TLS. Needs openssl."""

import hashlib, pathlib, socket, ssl, subprocess, threading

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


def context(files, ciphers=None, groups=None):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.maximum_version = ssl.TLSVersion.TLSv1_2
    c.load_cert_chain(*files)
    if ciphers:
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
                        l.cipher = t.cipher()[0]
                        l.serve(t, n)
                        l.seen.append("end")
                else:
                    l.serve(c, n)
                    l.seen.append("end")
        except (OSError, EOFError) as e:
            l.seen.append(repr(e))
