"""An access point for virtual boards, written from IEEE 802.11 (9.3.3, 11.3, 11.13, 12.4, 12.7) and not from firmware/wifi, so that
a mistake there is not repeated here. mixed: also offers WPA, with TKIP for the frames to everybody. security: "wpa2", "wpa3" with
protected management frames, or "both". by_hash: knows hash-to-element. wants_token: each SAE needs a second commit, with a token.
as_vendor: what was seen of the vendor firmware. Its confirm comes right behind its commit, it wants stations with WPA3 to insist on protected
frames, it answers without SAE to a station that it believes to be joined, and a new key for everybody comes with the version 3."""
import collections, hashlib, hmac, struct, time
import sae
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_wrap
from cipher import HEAD, HIDDEN, Wrong, bip_seal, ccmp_number, ccmp_open, ccmp_seal, cmac, tkip_seal

ASSOCIATE, ASSOCIATED, REASSOCIATE, REASSOCIATED, PROBE, PROBED, BEACON = 0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x80
DISASSOCIATE, AUTHENTICATE, DEAUTHENTICATE, ACTION, DATA = 0xa0, 0xb0, 0xc0, 0xd0, 0x08
TO_NET, FROM_NET, AGAIN, SLEEPS = 1, 2, 8, 0x10
NAME, RATES, CHANNEL, WAITING, SWITCH, MORE_RATES, RSN, TIMEOUT, RSNX = 0, 1, 3, 5, 37, 50, 48, 56, 244
TU, INTERVAL = 1024e-6, 100
ALL, SNAP, EAPOL = b"\xff" * 6, b"\xaa\xaa\x03\0\0\0", b"\x88\x8e"
AES, TKIP, SUITE, OLD_SUITE = 4, 2, b"\0\x0f\xac", b"\0\x50\xf2"
# In a message about keys: bits, and where its parts are
ACK, MIC, SECURE, ENCRYPTED, PAIR, INSTALL, REQUEST, ERROR = 0x80, 0x100, 0x200, 0x1000, 8, 0x40, 0x800, 0x400
NONCE, PROOF, LENGTH, CONTENT = 17, 81, 97, 99
KEY_TRIES, KEY_WAIT = 4, 1.0
PREVIOUS_GONE, NOT_AUTHENTICATED, NOT_ASSOCIATED, HANDSHAKE_TIMEOUT, GROUP_TIMEOUT, OTHER_ELEMENT = 3, 6, 7, 15, 16, 17
PASSWORD, SAE, MUST_PROTECT, CAN_PROTECT, BIP = b"\2", b"\x08", 0x40, 0x80, b"\6"
QUERY_TU = 400  # a station that does not answer for so long has lost its keys


def switch_element(channel, beacons):
    """The access point goes to that channel (9.4.2.18). The last of so many beacons is there"""
    return element(SWITCH, bytes([0, channel, beacons]))


def element(number, data):
    return bytes([number, len(data)]) + data


def elements(data):
    """{number: content} of the first of each"""
    found = {}
    while data:
        if len(data) < 2 or len(data) < 2 + data[1]:
            raise Wrong("an element that is cut off")
        found.setdefault(data[0], data[2:2 + data[1]])
        data = data[2 + data[1]:]
    return found


def suites(data, at):
    count, = struct.unpack_from("<H", data, at)
    end = at + 2 + 4 * count
    if end > len(data):
        raise Wrong("an RSN element that is cut off")
    return [data[i:i + 4] for i in range(at + 2, end, 4)], end


def hash_(key, data):
    return hmac.new(key, data, hashlib.sha1).digest()


def network_key(name, password):
    return hashlib.pbkdf2_hmac("sha1", password, name, 4096, 32)


def pair_keys(pmk, one, other, nonce, other_nonce, wpa3=False):
    """The one that proves messages, the one that wraps keys, and the one of the frames"""
    data = min(one, other) + max(one, other) + min(nonce, other_nonce) + max(nonce, other_nonce)
    ptk = sae.kdf(pmk, b"Pairwise key expansion", data, 48) if wpa3 else b"".join(hash_(pmk, b"Pairwise key expansion\0" + data + bytes([i])) for i in range(3))
    return ptk[:16], ptk[16:32], ptk[32:48]


def sign(message, kck):
    how = hash_ if message[6] & 7 == 2 else cmac
    return message[:PROOF] + how(kck, message[:PROOF] + bytes(16) + message[PROOF + 16:])[:16] + message[PROOF + 16:]


def key_message(info, counter, nonce=bytes(32), last=0, data=b"", kck=None, wpa3=False, version=None):
    m = bytes([2, 3]) + struct.pack(">HBHHQ", CONTENT - 4 + len(data), 2, info | ((0 if wpa3 else 2) if version is None else version), 16, counter) + nonce + bytes(16)
    m += last.to_bytes(6, "little") + bytes(2 + 8 + 16) + struct.pack(">H", len(data)) + data
    return sign(m, kck) if kck else m


def wrapped(kek, data):
    """Key data, filled up as 12.7.2 says"""
    if len(data) % 8 or len(data) < 16:
        data += b"\xdd" + bytes(max(16 - len(data), -len(data) % 8) - 1)
    return aes_key_wrap(kek, data)


def group_element(key, slot):
    return element(0xdd, SUITE + b"\1" + bytes([slot, 0]) + key)


def protect_element(key, slot, number):
    return element(0xdd, SUITE + b"\x09" + struct.pack("<H", slot) + number.to_bytes(6, "little") + key)


class Station:
    """What the access point knows of one"""

    def __init__(s, address, id):
        s.address, s.id = address, id    # id: its bit in the beacons
        s.associated = s.up = False      # up: it has the keys
        s.offer = None                   # the element with which it asked
        s.keys = s.next_keys = None      # (KCK, KEK, TK)
        s.nonce = None                   # ours of this handshake
        s.counter = s.number = s.heard = 0  # of messages about keys, of frames to it and from it
        s.goes_on = 0                    # number for the next frame to it, as if the key were the old one. 0 = no
        s.sequence = None                # of its last frame
        s.waits = s.timer = None         # for which answer: "2", "4" or "group"
        s.later = collections.deque()    # packets while the keys change
        s.pmk, s.wpa3 = None, False      # wpa3: and its management frames are protected
        s.next_pmk = None                # it has made another one, and has not asked to join with it yet
        s.heard_managed = 0              # the number of its last protected management frame
        s.query = s.query_timer = None   # the question whether it still has its keys, and the end of waiting
        s.lost = False                   # it did not answer that
        s.asleep, s.kept = False, []     # it has said so, and packets until it says that it is awake


class AccessPoint:
    """packet(ethernet) gets what comes from a station"""

    def __init__(p, loop, air, random, name, password, packet, log, channel=6, mixed=False, address=bytes.fromhex("021a11000001"),
                 dbm=-40, has_keys=lambda station: None, security="wpa2", by_hash=True, wants_token=False, as_vendor=False):
        """dbm: how strong the boards hear it. has_keys(station): it has joined here, also after new keys"""
        p.loop, p.air, p.random, p.name, p.packet, p.log = loop, air, random, name, packet, log
        p.channel, p.mixed, p.address, p.dbm, p.has_keys = channel, mixed, address, dbm, has_keys
        p.pmk, p.password, p.by_hash, p.wants_token = network_key(name, password), password, by_hash, wants_token
        p.as_vendor = as_vendor
        p.point = sae.hashed(name, password) if security != "wpa2" and by_hash else None
        p.on, p.sequence, p.stations, p.count = False, 0, {}, collections.Counter()
        p.fake = False  # somebody else with this name, who has no password: he tells that he is there, and hears nothing else
        pairwise = [AES, TKIP] if mixed else [AES]
        p.group_cipher = TKIP if mixed else AES

        def body(suite, abilities, ways=(PASSWORD,)):
            return (b"\1\0" + suite + bytes([p.group_cipher]) + struct.pack("<H", len(pairwise))
                    + b"".join(suite + bytes([c]) for c in pairwise) + struct.pack("<H", len(ways)) + b"".join(suite + w for w in ways) + abilities)
        p.wpa3, p.ways = security != "wpa2", {"wpa2": [PASSWORD], "both": [PASSWORD, SAE], "wpa3": [SAE]}[security]
        abilities = 0x0c | (CAN_PROTECT if p.wpa3 else 0) | (MUST_PROTECT if security == "wpa3" else 0)
        p.rsn = element(RSN, body(SUITE, bytes([abilities, 0]) + (b"\0\0" + SUITE + BIP if p.wpa3 else b""), p.ways))
        p.rsnx = element(RSNX, b"\x20") if p.wpa3 and by_hash else b""
        p.security = p.rsn + (element(0xdd, OLD_SUITE + b"\1" + body(OLD_SUITE, b"")) if mixed else b"")
        air.points.append(p)

    # ---- on and off

    def switch_on(p):
        assert not p.on
        p.on, p.began, p.beacons = True, time.monotonic(), 0
        p.stations.clear()
        p.meets = {}  # SAE that has begun: address -> Sae
        p.slot, p.group_key, p.group_number, p.old_group = 1, p.new_group_key(), 0, None
        p.protect_slot, p.protect_key, p.protect_number = 4, p.random.randbytes(16), 0
        p.forged = iter(())  # beacons of somebody else, see forge()
        p.moves = None  # to another channel: (channel, beacons until then), see move()
        p.kept = []  # packets to everybody, while one sleeps: they go out behind a beacon
        p.beacon()

    def switch_off(p):
        """As when its power is cut: it says nothing"""
        p.on = False
        p.beacon_timer.cancel()
        for s in p.stations.values():
            p.stop_waiting(s)
            p.stop_query(s)

    def hears(p, frame):
        return p.on and (not p.fake or frame[0] == PROBE)

    def clock(p):
        return int((time.monotonic() - p.began) * 1e6)

    # ---- frames

    def head(p, kind, to, flags=0, sender=None):
        p.sequence = (p.sequence + 1) % 4096
        return bytes([kind, flags]) + struct.pack("<H", 0 if to[0] & 1 else 44) + to + p.address + (sender or p.address) \
            + struct.pack("<H", p.sequence << 4)

    def manage(p, kind, to, body):
        p.air.send(p, to, lambda: p.on and p.head(kind, to) + body)

    def manage_station(p, s, kind, body):
        """Protected, if it is joined with WPA3"""
        if not (s.up and s.wpa3):
            p.manage(kind, s.address, body)
            return
        key = s.keys[2]

        def make():
            if not p.on:
                return b""
            s.number += 1
            return ccmp_seal(key, p.head(kind, s.address), s.number, body)
        p.air.send(p, s.address, make)

    def manage_all(p, kind, body, key=None, number=None):
        """To everybody, with a proof. key, number: as somebody else would make it"""
        p.protect_number += 1
        p.air.send_all(p, bip_seal(key or p.protect_key, p.head(kind, ALL), number or p.protect_number, body, p.protect_slot))

    def answer(p, kind, to, body):
        """Late, if the trouble says so"""
        p.loop.call_later(p.air.trouble.late_ms / 1000, p.manage, kind, to, body)

    def about(p, interval=INTERVAL):
        """What beacons and answers to a probe have"""
        return struct.pack("<QHH", p.clock(), interval, 0x0411) + element(NAME, p.name) \
            + element(RATES, bytes([0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36])) + element(CHANNEL, bytes([p.channel]))

    def more(p):
        return element(MORE_RATES, bytes([48, 72, 96, 108])) + p.security + p.rsnx

    def beacon(p):
        p.beacons += 1
        p.beacon_timer = p.loop.call_later(max(0, p.began + p.beacons * INTERVAL * TU - time.monotonic()), p.beacon)
        for early, make, dbm in p.forged:
            p.loop.call_at(p.beacon_timer.when() - early, lambda: p.air.send_all(p, make(), dbm))
            break
        news = b""
        if p.moves:
            channel, left = p.moves
            p.moves = (channel, left - 1) if left else None
            if left:
                news = switch_element(channel, left)
            else:
                p.channel = channel
        if p.air.trouble.hits("no_beacon"):
            return
        p.air.send_all(p, p.head(BEACON, ALL) + p.about() + p.waiting() + news + p.more())
        kept, p.kept = p.kept, []
        for packet in kept:
            p.to_all_now(*packet)

    def forge(p, times, early_ms, interval=INTERVAL, dbm=None, channel=None):
        """So long before each of the next beacons comes one of somebody else, for whom nothing ever waits. dbm: and so strong.
        channel: and it says that the access point goes there with its next beacon"""
        news = switch_element(int(channel), 1) if channel else b""
        p.forged = iter([(early_ms / 1000, lambda: p.head(BEACON, ALL) + p.about(interval) + element(WAITING, bytes(4)) + news + p.more(),
                          dbm if dbm is None else int(dbm))] * int(times))

    def move(p, channel, beacons=3, frame=False):
        """To another channel. beacons: so many say it before, 0 = none. frame: and a frame of its own says it, to each station"""
        p.moves = channel, beacons
        if frame:
            for s in p.stations.values():
                p.manage_station(s, ACTION, bytes([0, 4]) + switch_element(channel, beacons))

    def forge_goodbye(p, reason=2):
        """Somebody else tells every station that it is thrown out. The access point knows nothing of it"""
        for s in p.stations.values():
            p.manage(DEAUTHENTICATE, s.address, struct.pack("<H", reason))

    def waiting(p):
        """For which sleeping stations it has something (9.4.2.5)"""
        bits = bytearray(1 + max((s.id for s in p.stations.values() if s.kept), default=0) // 8)
        for s in p.stations.values():
            if s.kept:
                bits[s.id // 8] |= 1 << s.id % 8
        return element(WAITING, bytes([0, 1, bool(p.kept)]) + bits)

    def receive(p, f):
        try:
            p.take(f)
        except (Wrong, struct.error, IndexError) as e:
            p.count["wrong"] += 1
            p.log("from %s: %s" % (f[10:16].hex(":"), e))

    def take(p, f):
        if len(f) < HEAD:
            raise Wrong("a frame of %d bytes" % len(f))
        kind, sender, body = f[0], f[10:16], f[HEAD:]
        s = p.stations.get(sender)
        sequence = f[22:24]
        if s:
            if f[1] & AGAIN and sequence == s.sequence:
                p.count["twice"] += 1
                return
            s.sequence = sequence
            if s.associated:
                p.sleeps(s, bool(f[1] & SLEEPS))
        if kind == PROBE:
            if elements(body).get(NAME) in (b"", p.name):
                p.answer(PROBED, sender, p.about() + p.more())
        elif kind == AUTHENTICATE:
            algorithm, step, status = struct.unpack_from("<HHH", body)
            if algorithm == 3 and p.wpa3:
                p.meet(sender, step, status, body[6:])
            else:
                p.authenticate(sender, sequence, algorithm, step, status)
        elif not s:
            p.answer(DEAUTHENTICATE, sender, struct.pack("<H", NOT_AUTHENTICATED))
        elif kind in (ASSOCIATE, REASSOCIATE):
            p.associate(s, kind, body)
        elif kind in (DISASSOCIATE, DEAUTHENTICATE, ACTION):
            if s.up and s.wpa3:
                if not f[1] & HIDDEN:
                    p.count["not protected"] += 1
                    return
                number, slot = ccmp_number(f)
                body = ccmp_open(s.keys[2], f)
                if number <= s.heard_managed or slot:
                    raise Wrong("number %d of a management frame after %d" % (number, s.heard_managed))
                s.heard_managed = number
            if kind == ACTION:
                p.query_message(s, body)
                return
            p.log("%s leaves, reason %d" % (sender.hex(":"), *struct.unpack_from("<H", body)))
            p.forget(s)
        elif kind & 0x0c == DATA:
            if not s.associated:
                p.throw_out(s, NOT_ASSOCIATED)
            elif kind == DATA:
                p.data(s, f)
            elif kind != 0x48:  # nothing in it
                raise Wrong("data of the kind %02x" % kind)

    def sleeps(p, s, asleep):
        s.asleep = asleep
        while s.kept and not s.asleep:
            p.to_station(s, *s.kept.pop(0))

    def authenticate(p, sender, sequence, algorithm, step, status):
        if step != 1:
            raise Wrong("authentication step %d" % step)
        if sender in p.stations and not (p.stations[sender].up and p.stations[sender].wpa3):
            p.forget(p.stations[sender])
        if not algorithm and sender not in p.stations:
            p.new_station(sender).sequence = sequence
        p.answer(AUTHENTICATE, sender, struct.pack("<HHH", algorithm, 2, 13 if algorithm else 0))

    def new_station(p, address):
        used = {s.id for s in p.stations.values()}
        s = p.stations[address] = Station(address, next(i for i in range(1, 2008) if i not in used))
        s.pmk = p.pmk
        return s

    # ---- SAE

    def meet(p, sender, step, status, data):
        """A commit or a confirm. One that comes twice gets the same answer twice"""
        def answer(step, status, data):
            p.answer(AUTHENTICATE, sender, struct.pack("<HHH", 3, step, status) + data)
        if step == 1:
            if p.as_vendor and sender in p.stations:
                p.answer(AUTHENTICATE, sender, struct.pack("<HHH", 0, 2, 0))
                return
            by_hash = status == sae.BY_HASH
            if status not in (0, sae.BY_HASH) or data[:2] != sae.GROUP or by_hash and not p.by_hash:
                raise Wrong("a commit with status %d" % status)
            extra = data[98:] if by_hash else data[2:-96]
            token = b"token of " + sender
            if p.wants_token and extra != (sae.element(sae.TOKEN, token) if by_hash else token):
                p.count["tokens"] += 1
                answer(1, sae.WANTS_TOKEN, sae.GROUP + (sae.element(sae.TOKEN, token) if by_hash else token))
                return
            p.count["commits by hash" if by_hash else "commits by hunting"] += 1
            theirs = data[2:98] if by_hash else data[-96:]
            m = p.meets.get(sender)
            if not m or m.theirs != theirs:
                ours = (p.address, sender)
                m = p.meets[sender] = sae.Sae(p.password, sae.by_hash_of(p.point, *ours) if by_hash else sae.by_hunt(p.password, *ours), by_hash)
                m.take_commit(sae.GROUP + theirs)
            answer(1, status, m.commit())
            if p.as_vendor:
                answer(2, 0, m.confirm())
        elif step == 2:
            m = p.meets.get(sender)
            if not m:
                raise Wrong("a confirm without a commit")
            if status or not m.proved(data):
                p.count["wrong passwords"] += 1
                del p.meets[sender]
                answer(2, 15, b"")
                return
            s = p.stations.get(sender)
            if s and s.up and s.wpa3:
                s.next_pmk = m.pmk
            else:
                if s:
                    p.forget(s)
                s = p.new_station(sender)
                s.pmk, s.wpa3 = m.pmk, True
            if not p.as_vendor:
                answer(2, 0, m.confirm())
        else:
            raise Wrong("authentication step %d" % step)

    # ---- SA Query

    def ask_station(p, s):
        """Does it still have its keys?"""
        if s.query:
            return
        s.query = p.random.randbytes(2)
        p.count["queries"] += 1
        p.manage_station(s, ACTION, b"\x08\0" + s.query)
        s.query_timer = p.loop.call_later(QUERY_TU * TU, p.no_answer, s)

    def no_answer(p, s):
        s.query, s.lost = None, True

    def stop_query(p, s):
        if s.query_timer:
            s.query_timer.cancel()
        s.query = s.query_timer = None

    def query_message(p, s, body):
        if len(body) != 4 or body[0] != 8:
            raise Wrong("an action %s" % body.hex())
        if body[1] == 0:
            p.count["queries of stations"] += 1
            p.manage_station(s, ACTION, b"\x08\1" + body[2:])
        elif body[2:] == s.query:
            p.count["queries answered"] += 1
            p.stop_query(s)

    # ---- joining

    def associate(p, s, kind, body):
        if s.up and s.wpa3:
            if not s.lost:
                p.ask_station(s)
                p.answer(ASSOCIATED, s.address, struct.pack("<HHH", 0x0411, 30, 0) + element(TIMEOUT, b"\3" + struct.pack("<I", QUERY_TU)))
                return
            pmk = s.next_pmk
            p.forget(s)
            s = p.new_station(s.address)
            s.pmk, s.wpa3 = pmk, True
            if not pmk:
                raise Wrong("it asks to join without SAE")
        found = elements(body[4 if kind == ASSOCIATE else 10:])
        status = 0
        if found.get(NAME) != p.name:
            status = 1
        elif RSN not in found:
            status = 40
        else:
            rsn = found[RSN]
            pairwise, at = suites(rsn, 6)
            ways, at = suites(rsn, at)
            abilities = rsn[at] if len(rsn) > at else 0
            status = (rsn[:2] != b"\1\0" and 44 or rsn[2:6] != SUITE + bytes([p.group_cipher]) and 41
                      or pairwise != [SUITE + b"\4"] and 42 or ways != [SUITE + (SAE if s.wpa3 else PASSWORD)] and 43 or ways[0][3:] not in p.ways and 43
                      or s.wpa3 and not abilities & CAN_PROTECT and 31
                      or s.wpa3 and p.as_vendor and not abilities & MUST_PROTECT and 45 or 0)
        p.stop_waiting(s)
        s.associated, s.up, s.keys, s.offer = not status, False, None, element(RSN, found.get(RSN, b"")) + (element(RSNX, found[RSNX]) if RSNX in found else b"")
        p.answer(ASSOCIATED if kind == ASSOCIATE else REASSOCIATED, s.address,
                 struct.pack("<HHH", 0x0411, status, 0xc000 | s.id) + element(RATES, bytes([0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36])))
        if status:
            p.log("%s is refused, status %d" % (s.address.hex(":"), status))
        else:
            p.start_keys(s)

    def forget(p, s):
        p.stop_waiting(s)
        p.stop_query(s)
        s.associated = s.up = False
        p.stations.pop(s.address, None)

    def throw_out(p, s, reason):
        p.log("%s is thrown out, reason %d" % (s.address.hex(":"), reason))
        p.manage_station(s, DEAUTHENTICATE, struct.pack("<H", reason))
        p.forget(s)

    # ---- keys

    def new_group_key(p):
        return p.random.randbytes(32 if p.group_cipher == TKIP else 16)

    def protect_key_for(p, s):
        return protect_element(p.protect_key, p.protect_slot, p.protect_number) if s.wpa3 else b""

    def start_keys(p, s):
        """The four messages, at the beginning and for new keys later"""
        s.nonce, s.next_keys = p.random.randbytes(32), None
        p.ask(s, "2", lambda: key_message(ACK | PAIR, s.counter, s.nonce, wpa3=s.wpa3))

    def ask(p, s, waits, make, tries=KEY_TRIES):
        """Sends a message about keys until its answer is there"""
        p.stop_waiting(s)
        if not tries:
            p.throw_out(s, GROUP_TIMEOUT if waits == "group" else HANDSHAKE_TIMEOUT)
            return
        s.waits = waits
        s.counter += 1
        late = p.air.trouble.late_ms / 1000
        s.timer = p.loop.call_later(late, p.asked, s, waits, make, tries)

    def asked(p, s, waits, make, tries):
        p.to_station(s, p.address, EAPOL + make())
        s.timer = p.loop.call_later(KEY_WAIT, p.ask, s, waits, make, tries - 1)

    def stop_waiting(p, s):
        if s.timer:
            s.timer.cancel()
        s.waits = s.timer = None

    def keys_message(p, s, m):
        if len(m) < CONTENT or m[1] != 3 or m[4] != 2 or m[6] & 7 != (3 if s.wpa3 and p.as_vendor and s.waits == "group" else 0 if s.wpa3 else 2) or len(m) < 4 + int.from_bytes(m[2:4], "big"):
            raise Wrong("no message about keys")
        m = m[:4 + int.from_bytes(m[2:4], "big")]
        info, = struct.unpack_from(">H", m, 5)
        counter, = struct.unpack_from(">Q", m, 9)
        data = m[CONTENT:]
        if not info & MIC or info & (ACK | REQUEST | ERROR) or len(data) != int.from_bytes(m[LENGTH:CONTENT], "big"):
            raise Wrong("a message about keys with %04x and %d bytes" % (info, len(data)))
        if not s.waits or counter != s.counter:
            p.count["old messages about keys"] += 1  # to one that was sent again
            return
        first = bool(info & PAIR) and s.waits == "2" and not info & SECURE
        keys = pair_keys(s.pmk, p.address, s.address, s.nonce, m[NONCE:NONCE + 32], s.wpa3) if first else s.next_keys or s.keys
        if sign(m, keys[0]) != m:
            raise Wrong("message %s about keys with a wrong proof. Another password?" % s.waits)
        if first:
            if data != s.offer:
                p.throw_out(s, OTHER_ELEMENT)
                return
            s.next_keys = keys
            content = p.security + (p.rsnx if s.wpa3 else b"") + group_element(p.group_key, p.slot) + p.protect_key_for(s)
            p.ask(s, "4", lambda: key_message(ACK | MIC | SECURE | ENCRYPTED | PAIR | INSTALL, s.counter, s.nonce,
                                              p.group_number, wrapped(keys[1], content), keys[0], s.wpa3))
        elif s.waits == "4" and info & PAIR and info & SECURE:
            if p.air.trouble.hits("no_message_4", s.address):
                return
            p.stop_waiting(s)
            s.goes_on = s.number + 1 if s.up and p.air.trouble.hits("numbers_go_on", s.address) else 0
            s.keys, s.next_keys, s.number, s.heard, s.heard_managed = s.next_keys, None, 0, 0, 0
            p.log("%s has %s keys" % (s.address.hex(":"), "new" if s.up else "its"))
            p.count["pair keys"] += 1
            s.up = True
            p.has_keys(s)
            while s.later:
                p.to_station(s, *s.later.popleft())
        elif s.waits == "group" and not info & PAIR and info & SECURE:
            p.stop_waiting(s)
            p.count["group keys"] += 1
            p.group_changed()
        else:
            raise Wrong("message %04x about keys instead of %s" % (info, s.waits))

    def new_pair_keys(p):
        for s in p.stations.values():
            if s.up:
                p.start_keys(s)

    def change_group_key(p):
        """The old key is in use until all have the new one"""
        if p.old_group:
            raise ValueError("the last change is not over")
        if any(s.up and s.waits for s in p.stations.values()):
            raise ValueError("a station gets new keys right now")
        p.old_group = p.slot, p.group_key, p.group_number
        p.slot, p.group_key, p.group_number = 3 - p.slot, p.new_group_key(), 0
        p.protect_slot, p.protect_key, p.protect_number = 9 - p.protect_slot, p.random.randbytes(16), 0
        for s in list(p.stations.values()):
            if s.up:
                content = group_element(p.group_key, p.slot) + p.protect_key_for(s)
                p.ask(s, "group", lambda s=s, content=content: key_message(ACK | MIC | SECURE | ENCRYPTED, s.counter, last=0,
                                                          data=wrapped(s.keys[1], content), kck=s.keys[0], wpa3=s.wpa3, version=3 if s.wpa3 and p.as_vendor else None))
        p.group_changed()

    def group_changed(p):
        if not any(s.waits == "group" for s in p.stations.values()):
            p.old_group = None

    # ---- data

    def data(p, s, f):
        if f[1] & 0xc7 & ~HIDDEN != TO_NET or f[22] & 15:
            raise Wrong("data with the flags %02x" % f[1])
        content = f[HEAD:]
        if f[1] & HIDDEN:
            if not s.keys:
                raise Wrong("an encrypted frame before there are keys")
            number, slot = ccmp_number(f)
            content = ccmp_open(s.keys[2], f)
            if number <= s.heard or slot:
                raise Wrong("number %d after %d, key %d" % (number, s.heard, slot))
            s.heard = number
        elif s.up:
            raise Wrong("a frame that is not encrypted")
        if content[:6] != SNAP or len(content) < 8:
            raise Wrong("data without an LLC header")
        to, sender, content = f[16:22], f[10:16], content[6:]
        if content[:2] == EAPOL:
            p.keys_message(s, content[2:])
        elif not s.up:
            raise Wrong("data before there are keys")
        else:
            p.send_packet(to + sender + content, False)

    def send_packet(p, ethernet, from_net=True):
        """To the station or the stations it is for, and to the network"""
        to, sender, content = ethernet[:6], ethernet[6:12], ethernet[12:]
        if not p.on:
            return
        if to[0] & 1:
            p.to_all(to, sender, content)
        elif s := p.stations.get(to):
            if s.up:
                p.to_station(s, sender, content)
            return
        if not from_net:
            p.packet(ethernet)

    def to_station(p, s, sender, content):
        if s.waits == "4" and s.up and content[:2] != EAPOL:  # with which key? It knows after the answer
            s.later.append((sender, content))
            return
        if s.asleep:
            s.kept.append((sender, content))
            return

        def make():
            if not p.on or p.stations.get(s.address) is not s:
                return b""
            head = p.head(DATA, s.address, FROM_NET, sender)
            if not s.keys:
                return head + SNAP + content
            number, s.goes_on = s.goes_on, 0
            if not number:
                number = s.number = s.number + 1
            return ccmp_seal(s.keys[2], head, number, SNAP + content)
        p.air.send(p, s.address, make)

    def to_all(p, *packet):
        if any(s.asleep for s in p.stations.values()):
            p.kept.append(packet)
        else:
            p.to_all_now(*packet)

    def to_all_now(p, to, sender, content):
        head = p.head(DATA, to, FROM_NET, sender)
        if p.old_group:
            slot, key, number = p.old_group
            p.old_group = slot, key, number + 1
        else:
            slot, key, number = p.slot, p.group_key, p.group_number
            p.group_number += 1
        seal = tkip_seal if p.group_cipher == TKIP else ccmp_seal
        p.air.send_all(p, seal(key, head, number + 1, SNAP + content, slot))
