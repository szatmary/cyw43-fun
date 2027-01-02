"""An access point with WPA2-PSK for virtual boards, written from IEEE 802.11 (9.3.3, 11.3, 12.7) and not from
firmware/wifi, so that a mistake there is not repeated here. mixed: also offers WPA, with TKIP for the frames to everybody."""
import collections, hashlib, hmac, struct, time
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_wrap
from cipher import HEAD, HIDDEN, Wrong, ccmp_number, ccmp_open, ccmp_seal, tkip_seal

ASSOCIATE, ASSOCIATED, REASSOCIATE, REASSOCIATED, PROBE, PROBED, BEACON = 0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x80
DISASSOCIATE, AUTHENTICATE, DEAUTHENTICATE, DATA = 0xa0, 0xb0, 0xc0, 0x08
TO_NET, FROM_NET, AGAIN, SLEEPS = 1, 2, 8, 0x10
NAME, RATES, CHANNEL, WAITING, MORE_RATES, RSN = 0, 1, 3, 5, 50, 48
TU, INTERVAL = 1024e-6, 100
ALL, SNAP, EAPOL = b"\xff" * 6, b"\xaa\xaa\x03\0\0\0", b"\x88\x8e"
AES, TKIP, SUITE, OLD_SUITE = 4, 2, b"\0\x0f\xac", b"\0\x50\xf2"
# In a message about keys: bits, and where its parts are
ACK, MIC, SECURE, ENCRYPTED, PAIR, INSTALL, REQUEST, ERROR = 0x80, 0x100, 0x200, 0x1000, 8, 0x40, 0x800, 0x400
NONCE, PROOF, LENGTH, CONTENT = 17, 81, 97, 99
KEY_TRIES, KEY_WAIT = 4, 1.0
PREVIOUS_GONE, NOT_AUTHENTICATED, NOT_ASSOCIATED, HANDSHAKE_TIMEOUT, GROUP_TIMEOUT, OTHER_ELEMENT = 3, 6, 7, 15, 16, 17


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


def pair_keys(pmk, one, other, nonce, other_nonce):
    """The one that proves messages, the one that wraps keys, and the one of the frames"""
    data = min(one, other) + max(one, other) + min(nonce, other_nonce) + max(nonce, other_nonce)
    ptk = b"".join(hash_(pmk, b"Pairwise key expansion\0" + data + bytes([i])) for i in range(3))
    return ptk[:16], ptk[16:32], ptk[32:48]


def sign(message, kck):
    return message[:PROOF] + hash_(kck, message[:PROOF] + bytes(16) + message[PROOF + 16:])[:16] + message[PROOF + 16:]


def key_message(info, counter, nonce=bytes(32), last=0, data=b"", kck=None):
    m = bytes([2, 3]) + struct.pack(">HBHHQ", CONTENT - 4 + len(data), 2, info | 2, 16, counter) + nonce + bytes(16)
    m += last.to_bytes(6, "little") + bytes(2 + 8 + 16) + struct.pack(">H", len(data)) + data
    return sign(m, kck) if kck else m


def wrapped(kek, data):
    """Key data, filled up as 12.7.2 says"""
    if len(data) % 8 or len(data) < 16:
        data += b"\xdd" + bytes(max(16 - len(data), -len(data) % 8) - 1)
    return aes_key_wrap(kek, data)


def group_element(key, slot):
    return element(0xdd, SUITE + b"\1" + bytes([slot, 0]) + key)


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
        s.asleep, s.kept = False, []     # it has said so, and packets until it says that it is awake


class AccessPoint:
    """packet(ethernet) gets what comes from a station"""

    def __init__(p, loop, air, random, name, password, packet, log, channel=6, mixed=False, address=bytes.fromhex("021a11000001"),
                 dbm=-40, has_keys=lambda station: None):
        """dbm: how strong the boards hear it. has_keys(station): it has joined here, also after new keys"""
        p.loop, p.air, p.random, p.name, p.packet, p.log = loop, air, random, name, packet, log
        p.channel, p.mixed, p.address, p.dbm, p.has_keys = channel, mixed, address, dbm, has_keys
        p.pmk = network_key(name, password)
        p.on, p.sequence, p.stations, p.count = False, 0, {}, collections.Counter()
        p.fake = False  # somebody else with this name, who has no password: he tells that he is there, and hears nothing else
        pairwise = [AES, TKIP] if mixed else [AES]
        p.group_cipher = TKIP if mixed else AES

        def body(suite, abilities):
            return (b"\1\0" + suite + bytes([p.group_cipher]) + struct.pack("<H", len(pairwise))
                    + b"".join(suite + bytes([c]) for c in pairwise) + b"\1\0" + suite + b"\2" + abilities)
        p.rsn = element(RSN, body(SUITE, b"\x0c\0"))
        p.security = p.rsn + (element(0xdd, OLD_SUITE + b"\1" + body(OLD_SUITE, b"")) if mixed else b"")
        air.points.append(p)

    # ---- on and off

    def switch_on(p):
        assert not p.on
        p.on, p.began, p.beacons = True, time.monotonic(), 0
        p.stations.clear()
        p.slot, p.group_key, p.group_number, p.old_group = 1, p.new_group_key(), 0, None
        p.forged = iter(())  # beacons of somebody else, see forge()
        p.kept = []  # packets to everybody, while one sleeps: they go out behind a beacon
        p.beacon()

    def switch_off(p):
        """As when its power is cut: it says nothing"""
        p.on = False
        p.beacon_timer.cancel()
        for s in p.stations.values():
            p.stop_waiting(s)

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

    def answer(p, kind, to, body):
        """Late, if the trouble says so"""
        p.loop.call_later(p.air.trouble.late_ms / 1000, p.manage, kind, to, body)

    def about(p, interval=INTERVAL):
        """What beacons and answers to a probe have"""
        return struct.pack("<QHH", p.clock(), interval, 0x0411) + element(NAME, p.name) \
            + element(RATES, bytes([0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36])) + element(CHANNEL, bytes([p.channel]))

    def more(p):
        return element(MORE_RATES, bytes([48, 72, 96, 108])) + p.security

    def beacon(p):
        p.beacons += 1
        p.beacon_timer = p.loop.call_later(max(0, p.began + p.beacons * INTERVAL * TU - time.monotonic()), p.beacon)
        for early, make, dbm in p.forged:
            p.loop.call_at(p.beacon_timer.when() - early, lambda: p.air.send_all(p, make(), dbm))
            break
        if p.air.trouble.hits("no_beacon"):
            return
        p.air.send_all(p, p.head(BEACON, ALL) + p.about() + p.waiting() + p.more())
        kept, p.kept = p.kept, []
        for packet in kept:
            p.to_all_now(*packet)

    def forge(p, times, early_ms, interval=INTERVAL, dbm=None):
        """So long before each of the next beacons comes one of somebody else, for whom nothing ever waits. dbm: and so strong"""
        p.forged = iter([(early_ms / 1000, lambda: p.head(BEACON, ALL) + p.about(interval) + element(WAITING, bytes(4)) + p.more(),
                          dbm if dbm is None else int(dbm))] * int(times))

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
            p.authenticate(sender, sequence, *struct.unpack_from("<HHH", body))
        elif not s:
            p.answer(DEAUTHENTICATE, sender, struct.pack("<H", NOT_AUTHENTICATED))
        elif kind in (ASSOCIATE, REASSOCIATE):
            p.associate(s, kind, body)
        elif kind in (DISASSOCIATE, DEAUTHENTICATE):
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
        if sender in p.stations:
            p.forget(p.stations[sender])
        if not algorithm:
            used = {s.id for s in p.stations.values()}
            p.stations[sender] = Station(sender, next(i for i in range(1, 2008) if i not in used))
            p.stations[sender].sequence = sequence
        p.answer(AUTHENTICATE, sender, struct.pack("<HHH", algorithm, 2, 13 if algorithm else 0))

    def associate(p, s, kind, body):
        found = elements(body[4 if kind == ASSOCIATE else 10:])
        status = 0
        if found.get(NAME) != p.name:
            status = 1
        elif RSN not in found:
            status = 40
        else:
            rsn = found[RSN]
            pairwise, at = suites(rsn, 6)
            ways, _ = suites(rsn, at)
            status = (rsn[:2] != b"\1\0" and 44 or rsn[2:6] != SUITE + bytes([p.group_cipher]) and 41
                      or pairwise != [SUITE + b"\4"] and 42 or ways != [SUITE + b"\2"] and 43 or 0)
        p.stop_waiting(s)
        s.associated, s.up, s.keys, s.offer = not status, False, None, element(RSN, found.get(RSN, b""))
        p.answer(ASSOCIATED if kind == ASSOCIATE else REASSOCIATED, s.address,
                 struct.pack("<HHH", 0x0411, status, 0xc000 | s.id) + element(RATES, bytes([0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36])))
        if status:
            p.log("%s is refused, status %d" % (s.address.hex(":"), status))
        else:
            p.start_keys(s)

    def forget(p, s):
        p.stop_waiting(s)
        s.associated = s.up = False
        p.stations.pop(s.address, None)

    def throw_out(p, s, reason):
        p.log("%s is thrown out, reason %d" % (s.address.hex(":"), reason))
        p.forget(s)
        p.manage(DEAUTHENTICATE, s.address, struct.pack("<H", reason))

    # ---- keys

    def new_group_key(p):
        return p.random.randbytes(32 if p.group_cipher == TKIP else 16)

    def start_keys(p, s):
        """The four messages, at the beginning and for new keys later"""
        s.nonce, s.next_keys = p.random.randbytes(32), None
        p.ask(s, "2", lambda: key_message(ACK | PAIR, s.counter, s.nonce))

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
        if len(m) < CONTENT or m[1] != 3 or m[4] != 2 or len(m) < 4 + int.from_bytes(m[2:4], "big"):
            raise Wrong("no message about keys")
        m = m[:4 + int.from_bytes(m[2:4], "big")]
        info, = struct.unpack_from(">H", m, 5)
        counter, = struct.unpack_from(">Q", m, 9)
        data = m[CONTENT:]
        if info & 7 != 2 or not info & MIC or info & (ACK | REQUEST | ERROR) or len(data) != int.from_bytes(m[LENGTH:CONTENT], "big"):
            raise Wrong("a message about keys with %04x and %d bytes" % (info, len(data)))
        if not s.waits or counter != s.counter:
            p.count["old messages about keys"] += 1  # to one that was sent again
            return
        first = bool(info & PAIR) and s.waits == "2" and not info & SECURE
        keys = pair_keys(p.pmk, p.address, s.address, s.nonce, m[NONCE:NONCE + 32]) if first else s.next_keys or s.keys
        if sign(m, keys[0]) != m:
            raise Wrong("message %s about keys with a wrong proof. Another password?" % s.waits)
        if first:
            if data != s.offer:
                p.throw_out(s, OTHER_ELEMENT)
                return
            s.next_keys = keys
            content = p.security + group_element(p.group_key, p.slot)
            p.ask(s, "4", lambda: key_message(ACK | MIC | SECURE | ENCRYPTED | PAIR | INSTALL, s.counter, s.nonce,
                                              p.group_number, wrapped(keys[1], content), keys[0]))
        elif s.waits == "4" and info & PAIR and info & SECURE:
            if p.air.trouble.hits("no_message_4", s.address):
                return
            p.stop_waiting(s)
            s.goes_on = s.number + 1 if s.up and p.air.trouble.hits("numbers_go_on", s.address) else 0
            s.keys, s.next_keys, s.number, s.heard = s.next_keys, None, 0, 0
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
        for s in list(p.stations.values()):
            if s.up:
                content = group_element(p.group_key, p.slot)
                p.ask(s, "group", lambda s=s: key_message(ACK | MIC | SECURE | ENCRYPTED, s.counter, last=0,
                                                          data=wrapped(s.keys[1], content), kck=s.keys[0]))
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
