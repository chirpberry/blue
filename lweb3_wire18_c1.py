"""
LWEB3 0xC1 wire, reference implementation v1.1 (FROZEN, 2026-12-30).

Frame: HEADER 18 B | KEY_LEN 1 B | BODY 0..63 B | TAG 4 B   (23..86 B)
Big-endian everywhere. ChaCha20 (RFC 8439, counter 0) + keyed BLAKE2s, encrypt-then-MAC.
X25519 pairing. Python 3.10+, needs `cryptography`.
"""
from __future__ import annotations
import hashlib, hmac, struct
from dataclasses import dataclass, field
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization

VERSION = "1.1"
MAGIC_VER = 0xC1
HDR_LEN, TAG_LEN, BODY_MAX = 18, 4, 63
FRAME_MIN, FRAME_MAX = 23, 86

# TYPE (byte 1 low nibble); 0x7-0xF reserved
TYPE_HELLO, TYPE_HELLO_ECHO, TYPE_TEXT, TYPE_DM, TYPE_ACK, TYPE_TUNNEL_REQ = 1, 2, 3, 4, 5, 6
# FLAGS (byte 1 high nibble). HOP0_ACOUSTIC: originator only, relays never change it.
FLAG_ENC, FLAG_HOP0_ACOUSTIC, FLAG_ACK_REQ, FLAG_URGENT = 0x1, 0x2, 0x4, 0x8
# BAND_ID (byte 15 high nibble)
BAND_AUTO, BAND_AUDIBLE, BAND_HAILING, BAND_6TH, BAND_8TH_HALF = 0x0, 0x4, 0x5, 0x6, 0x8

BROADCAST = 0xFFFFFFFF
BAD_SRC = (0x00000000, 0xFFFFFFFF)
EPOCH_GUARD_MIN = 5
REPLAY_WINDOW = 64

# DM ports (body byte 0)
PORT_SOS, PORT_METER_RESERVED, PORT_LINK = 0x00, 0x02, 0x06
PORT_CHAT, PORT_CHIRP_SEND, PORT_LISTEN, PORT_WEBHOOK, PORT_VIDEO, PORT_TELEMETRY = 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E
PORT_LUA_RPC, PORT_LUA_CTL = 0x40, 0x41

HELLO_KEY = hashlib.blake2s(b"LWEB3-HELLO", digest_size=32).digest()   # published bootstrap key


class Reject(Exception):
    pass


# ======================= keys and identity =======================
def _kdf(master: bytes, label: bytes, gen: int) -> bytes:
    return hashlib.blake2s(label + struct.pack(">I", gen), key=master, digest_size=32).digest()

def k_enc(master: bytes, gen: int) -> bytes:  return _kdf(master, b"LWEB3-ENC", gen)
def k_e2e(master: bytes, gen: int) -> bytes:  return _kdf(master, b"LWEB3-E2E", gen)
def k_hop(mesh_master: bytes, hop_gen: int) -> bytes: return _kdf(mesh_master, b"LWEB3-HOP", hop_gen)

def src_from_pubkey(pub: bytes) -> int:
    """SRC_ID = first 4 B of BLAKE2s(pubkey), re-hashed (deterministically) while 0 or FFFFFFFF."""
    h = pub
    while True:
        h = hashlib.blake2s(h, digest_size=32).digest()
        s = int.from_bytes(h[:4], "big")
        if s not in BAD_SRC:
            return s

def pub_bytes(sk: X25519PrivateKey) -> bytes:
    return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

def pair_master(sk: X25519PrivateKey, my_pub: bytes, peer_pub: bytes) -> bytes:
    shared = sk.exchange(X25519PublicKey.from_public_bytes(peer_pub))
    a, b = sorted([my_pub, peer_pub])
    return hashlib.blake2s(b"LWEB3-MASTER" + a + b, key=shared, digest_size=32).digest()

def sas(master: bytes) -> str:
    """6-digit code both screens show after pairing."""
    n = int.from_bytes(hashlib.blake2s(b"LWEB3-SAS", key=master, digest_size=3).digest(), "big")
    return f"{n % 1_000_000:06d}"


# ======================= checks and crypto =======================
def crc16_ccitt(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc

def hop_check(first16: bytes, hop_key: bytes | None) -> int:
    if hop_key is None:
        return crc16_ccitt(first16)
    return int.from_bytes(hashlib.blake2s(first16, key=hop_key, digest_size=2).digest(), "big")

def nonce(src: int, epoch: int, seq: int) -> bytes:
    return struct.pack(">IHH", src, epoch, seq) + b"\x00" * 4

def chacha20(key: bytes, nonce12: bytes, data: bytes) -> bytes:
    return Cipher(algorithms.ChaCha20(key, b"\x00" * 4 + nonce12), mode=None).encryptor().update(data)

def e2e_tag(key: bytes, hdr: bytes, key_len: int, ct: bytes) -> bytes:
    return hashlib.blake2s(hdr[:14] + bytes([key_len]) + ct, key=key, digest_size=4).digest()


# ======================= header =======================
@dataclass
class Header:
    ptype: int
    flags: int
    dest: int
    src: int
    epoch: int
    seq: int
    hop_limit: int = 15
    hop_start: int = 15
    band: int = BAND_6TH
    snr_nib: int = 0

    def first16(self) -> bytes:
        return struct.pack(">BBIIHHBB", MAGIC_VER,
                           ((self.flags & 0xF) << 4) | (self.ptype & 0xF),
                           self.dest & 0xFFFFFFFF, self.src & 0xFFFFFFFF,
                           self.epoch & 0xFFFF, self.seq & 0xFFFF,
                           ((self.hop_limit & 0xF) << 4) | (self.hop_start & 0xF),
                           ((self.band & 0xF) << 4) | (self.snr_nib & 0xF))

    @classmethod
    def parse(cls, b: bytes) -> "Header":
        m, ft, d, s, e, q, hp, bs = struct.unpack(">BBIIHHBB", b[:16])
        if m != MAGIC_VER:
            raise Reject("bad_magic")
        return cls(ft & 0xF, ft >> 4, d, s, e, q, hp >> 4, hp & 0xF, bs >> 4, bs & 0xF)

def snr_to_nib(db: float) -> int:
    return max(0, min(15, round((db + 6.0) / 2.0)))


# ======================= build / relay =======================
def build(h: Header, body: bytes, master: bytes, gen: int, hop_key: bytes | None) -> bytes:
    if len(body) > BODY_MAX:
        raise ValueError("body > 63")
    if h.src in BAD_SRC:
        raise ValueError("bad src")
    key_len = ((gen & 3) << 6) | len(body)
    ct = chacha20(k_enc(master, gen), nonce(h.src, h.epoch, h.seq), body) if h.flags & FLAG_ENC else body
    f16 = h.first16()
    hdr = f16 + struct.pack(">H", hop_check(f16, hop_key))
    return hdr + bytes([key_len]) + ct + e2e_tag(k_e2e(master, gen), hdr, key_len, ct)

def relay(frame: bytes, hop_key_in, hop_key_out, band_out: int, snr_db: float) -> bytes | None:
    """Check hop, decrement HOP_LIMIT, rewrite bytes 14-17 only."""
    if not FRAME_MIN <= len(frame) <= FRAME_MAX:
        return None
    if int.from_bytes(frame[16:18], "big") != hop_check(frame[:16], hop_key_in):
        return None
    lim, start = frame[14] >> 4, frame[14] & 0xF
    if lim == 0:
        return None
    f16 = frame[:14] + bytes([((lim - 1) << 4) | start, ((band_out & 0xF) << 4) | snr_to_nib(snr_db)])
    return f16 + struct.pack(">H", hop_check(f16, hop_key_out)) + frame[18:]


# ======================= replay (SEQ-primary, EPOCH guard) =======================
@dataclass
class Window:
    epoch: int = 0
    hi: int | None = None
    mask: int = 0

    def check(self, epoch: int, seq: int) -> bool:
        if self.hi is None:
            return True
        if epoch and self.epoch:
            de = ((epoch - self.epoch + 0x8000) & 0xFFFF) - 0x8000
            if abs(de) > EPOCH_GUARD_MIN:
                return False
        d = ((seq - self.hi + 0x8000) & 0xFFFF) - 0x8000
        if d > 0:
            return True
        return -d < REPLAY_WINDOW and not (self.mask >> -d) & 1

    def accept(self, epoch: int, seq: int) -> None:
        if self.hi is None:
            self.hi, self.mask, self.epoch = seq, 1, epoch
            return
        d = ((seq - self.hi + 0x8000) & 0xFFFF) - 0x8000
        if d > 0:
            self.mask = ((self.mask << d) | 1) & ((1 << REPLAY_WINDOW) - 1) if d < REPLAY_WINDOW else 1
            self.hi = seq
            if epoch:
                self.epoch = epoch
        else:
            self.mask |= 1 << -d


@dataclass
class Peer:
    """Per-SRC state: current generation and a replay window for it and the one before."""
    gen: int = 0
    win: dict = field(default_factory=dict)

    def window(self, g: int) -> Window:
        return self.win.setdefault(g, Window())

    def advance(self, g: int) -> None:
        self.gen = g
        for old in [k for k in self.win if k < g - 1]:
            del self.win[old]


# ======================= receive =======================
def open_frame(frame: bytes, master: bytes, peer: Peer, hop_key: bytes | None):
    if not FRAME_MIN <= len(frame) <= FRAME_MAX:
        raise Reject("bad_length")
    key_len = frame[18]
    n = key_len & 0x3F
    if len(frame) != FRAME_MIN + n:
        raise Reject("len_mismatch")
    h = Header.parse(frame)
    if h.src in BAD_SRC:
        raise Reject("bad_src")
    if int.from_bytes(frame[16:18], "big") != hop_check(frame[:16], hop_key):
        raise Reject("hop_check")
    gm = key_len >> 6
    delta = (gm - (peer.gen & 3)) & 3
    cands = [peer.gen + delta] + ([peer.gen - 1] if delta == 3 and peer.gen > 0 else [])
    ct, tag = frame[19:19 + n], frame[19 + n:]
    gen = next((g for g in cands
                if hmac.compare_digest(e2e_tag(k_e2e(master, g), frame, key_len, ct), tag)), None)
    if gen is None:
        raise Reject("tag")
    w = peer.window(gen)
    if not w.check(h.epoch, h.seq):
        raise Reject("replay")
    w.accept(h.epoch, h.seq)
    if gen > peer.gen:
        peer.advance(gen)
    body = chacha20(k_enc(master, gen), nonce(h.src, h.epoch, h.seq), ct) if h.flags & FLAG_ENC else ct
    return h, gen, body


# ======================= pairing (HELLO / HELLO_ECHO) =======================
def hello(sk: X25519PrivateKey, epoch: int, seq: int, want_band: int = BAND_6TH) -> bytes:
    pk = pub_bytes(sk)
    h = Header(TYPE_HELLO, FLAG_HOP0_ACOUSTIC, BROADCAST, src_from_pubkey(pk), epoch, seq, band=want_band)
    return build(h, pk, HELLO_KEY, 0, None)

def open_hello(frame: bytes) -> tuple[Header, bytes]:
    h, _, pk = open_frame(frame, HELLO_KEY, Peer(), None)
    if h.ptype != TYPE_HELLO or len(pk) != 32 or h.flags & FLAG_ENC:
        raise Reject("bad_hello")
    if h.src != src_from_pubkey(pk):
        raise Reject("src_not_key")
    return h, pk

def hello_echo(sk: X25519PrivateKey, peer_pk: bytes, epoch: int, seq: int) -> tuple[bytes, bytes]:
    pk = pub_bytes(sk)
    master = pair_master(sk, pk, peer_pk)
    h = Header(TYPE_HELLO_ECHO, FLAG_HOP0_ACOUSTIC, src_from_pubkey(peer_pk), src_from_pubkey(pk), epoch, seq)
    return build(h, pk, master, 0, None), master

def open_echo(frame: bytes, sk: X25519PrivateKey) -> tuple[Header, bytes]:
    """Initiator side: derive master from the echo's key; the tag proves the responder holds it."""
    h = Header.parse(frame)
    n = frame[18] & 0x3F
    peer_pk = frame[19:19 + n]
    if h.ptype != TYPE_HELLO_ECHO or len(peer_pk) != 32 or h.src != src_from_pubkey(peer_pk):
        raise Reject("bad_echo")
    master = pair_master(sk, pub_bytes(sk), peer_pk)
    open_frame(frame, master, Peer(), None)
    return h, master


# ======================= simple bodies =======================
def ack_body(epoch: int, seq: int) -> bytes:        return struct.pack(">HH", epoch, seq)
def tunnel_body(band: int, hold_s: int) -> bytes:   return bytes([band & 0xF, hold_s & 0xFF])

def chat(text: str) -> bytes:
    b = text.encode("utf-8")
    if len(b) > 62:
        raise ValueError("chat > 62 bytes")
    return bytes([PORT_CHAT]) + b

def chirp_send(band, repeat, symbol, mode, dur_10ms, gap_10ms, gain_pct) -> bytes:
    return bytes([PORT_CHIRP_SEND, (band & 0xF) << 4 | (repeat & 0xF), (symbol & 0x3F) << 2 | (mode & 3),
                  dur_10ms & 0xFF, gap_10ms & 0xFF, min(gain_pct, 100)])

def listen(band, flags, window_s, fwd_lo16=0) -> bytes:
    return bytes([PORT_LISTEN, (band & 0xF) << 4 | (flags & 0xF), window_s & 0xFF]) + struct.pack(">H", fwd_lo16)

def webhook(template, arg0, arg1, tag6: bytes | None = None) -> bytes:
    b = struct.pack(">BBhh", PORT_WEBHOOK, template, arg0, arg1)
    if tag6 is not None:
        if len(tag6) != 6:
            raise ValueError("tag must be 6 bytes")
        b += tag6
    return b

def video(cam, res, store, clip_s, prebuf_s, event_tag, webhook_id) -> bytes:
    return struct.pack(">BBBBHH", PORT_VIDEO, (cam & 3) << 6 | (res & 7) << 3 | (store & 7),
                       clip_s, prebuf_s, event_tag, webhook_id)


# ======================= 0x0E telemetry =======================
BASE_FIELDS = [(0x1, "batt", 1), (0x2, "temp", 2), (0x4, "humid", 1), (0x8, "counter", 4)]
EXT_LEN = {0x0: 0, 0x1: 8, 0x2: 6, 0x3: 6, 0x4: 5, 0x5: 6, 0x6: 4, 0x7: 4}   # 0x8 = delta batch, variable
EXT_DELTA = 0x8

def batt_code(mv: int) -> int:  return max(0, min(255, (mv - 1800) // 10))

def telemetry(batt_mv=None, temp_c=None, humid_pct=None, counter=None, ext=0, ext_bytes=b"",
              deltas_c=None, interval_min=0) -> bytes:
    mask, b = 0, b""
    if batt_mv is not None:   mask |= 1; b += bytes([batt_code(batt_mv)])
    if temp_c is not None:    mask |= 2; b += struct.pack(">h", round(temp_c * 100))
    if humid_pct is not None: mask |= 4; b += bytes([min(200, round(humid_pct * 2))])
    if counter is not None:   mask |= 8; b += struct.pack(">I", counter)
    if ext == EXT_DELTA:
        if not mask & 2 or not deltas_c or not 1 <= len(deltas_c) <= 7 or not 1 <= interval_min <= 31:
            raise ValueError("delta batch needs temp anchor, 1..7 deltas, interval 1..31 min")
        b += bytes([(interval_min << 3) | len(deltas_c)])
        b += bytes([max(-127, min(127, round(d * 10))) & 0xFF for d in deltas_c])
    else:
        if len(ext_bytes) != EXT_LEN[ext]:
            raise ValueError("ext length")
        b += ext_bytes
    return bytes([PORT_TELEMETRY, (ext << 4) | mask]) + b

def parse_telemetry(body: bytes) -> dict:
    if body[0] != PORT_TELEMETRY:
        raise Reject("not_telemetry")
    ext, mask, i, out = body[1] >> 4, body[1] & 0xF, 2, {}
    for bit, name, n in BASE_FIELDS:
        if mask & bit:
            raw = body[i:i + n]; i += n
            if name == "batt":    out[name] = 1800 + raw[0] * 10
            elif name == "temp":  out[name] = struct.unpack(">h", raw)[0] / 100
            elif name == "humid": out[name] = raw[0] / 2
            else:                 out[name] = struct.unpack(">I", raw)[0]
    if ext == EXT_DELTA:
        cad = body[i]; i += 1
        k, out["interval_min"] = cad & 7, cad >> 3
        ds = [int.from_bytes(body[i + j:i + j + 1], "big", signed=True) for j in range(k)]
        i += k
        t, series = out["temp"], [out["temp"]]
        for d in ds:
            t = round(t + d / 10, 2); series.append(t)
        out["temp_series"] = series
    else:
        out["ext"], out["ext_bytes"] = ext, body[i:i + EXT_LEN.get(ext, 0)]
        i += EXT_LEN.get(ext, 0)
    if i != len(body):
        raise Reject("telemetry_length")
    return out


# ======================= 0x06 PHY hyperlink =======================
LINK_AUTOJUMP, LINK_FETCH_ON_TAP, LINK_HAS_DEST, LINK_HAS_HASH = 0x1, 0x2, 0x4, 0x8

def app_hash(bundle: bytes) -> bytes:
    return hashlib.blake2s(bundle, digest_size=8).digest()

def link(target_band, target_port, flags=0, node=None, hash8=None, label="") -> bytes:
    if node is not None: flags |= LINK_HAS_DEST
    if hash8 is not None: flags |= LINK_HAS_HASH
    b = bytes([PORT_LINK, (flags & 0xF) << 4 | (target_band & 0xF), target_port])
    if node is not None: b += struct.pack(">I", node)
    if hash8 is not None: b += hash8
    lb = label.encode("utf-8")
    if len(lb) > 16:
        raise ValueError("label > 16 bytes")
    return b + lb

def autojump_allowed(h: Header, link_body: bytes) -> bool:
    """AutoJump only from a paired DM (tagged with a pair key), never from a broadcast."""
    return bool(link_body[1] >> 4 & LINK_AUTOJUMP) and h.ptype == TYPE_DM and h.dest != BROADCAST


# ======================= 0x40 Lua RPC / 0x41 Lua control =======================
ARG_NIL, ARG_BOOL, ARG_I16, ARG_I32, ARG_STR = 0, 1, 2, 3, 4
LUA_RUN, LUA_STOP, LUA_EVENT = 1, 2, 3

def lua_rpc(slot: int, func: int, *args) -> bytes:
    b = bytes([PORT_LUA_RPC, (slot & 0xF) << 4 | (func & 0xF), len(args)])
    for a in args:
        if a is None:              b += bytes([ARG_NIL])
        elif isinstance(a, bool):  b += bytes([ARG_BOOL, int(a)])
        elif isinstance(a, int) and -32768 <= a <= 32767: b += bytes([ARG_I16]) + struct.pack(">h", a)
        elif isinstance(a, int):   b += bytes([ARG_I32]) + struct.pack(">i", a)
        else:
            s = str(a).encode("utf-8"); b += bytes([ARG_STR, len(s)]) + s
    if len(b) > BODY_MAX:
        raise ValueError("rpc > 63")
    return b

def lua_ctl(op: int, hash8: bytes, event: int = 0) -> bytes:
    """0x41: run / stop / event for an app already loaded (code never travels on this wire)."""
    return bytes([PORT_LUA_CTL, op]) + hash8 + (bytes([event]) if op == LUA_EVENT else b"")


# ======================= ghost frame and symbols =======================
def ghost_pack(ptype: int, snr_nib: int, dest: int, seq: int) -> int:
    p = ((ptype & 0xF) << 42) | ((snr_nib & 0xF) << 38) | ((dest & 0xFFFFFF) << 14) | (seq & 0x3FFF)
    return (p << 8) | (crc16_ccitt(p.to_bytes(6, "big")) & 0xFF)

def ghost_unpack(w: int):
    p = w >> 8
    if crc16_ccitt(p.to_bytes(6, "big")) & 0xFF != w & 0xFF:
        raise Reject("ghost_crc")
    return (p >> 42) & 0xF, (p >> 38) & 0xF, (p >> 14) & 0xFFFFFF, p & 0x3FFF

def gray(s: int) -> int:   return s ^ (s >> 1)
def ungray(g: int) -> int:
    s = g
    for sh in (1, 2, 4):
        s ^= s >> sh
    return s & 0x3F

def to_symbols(b: bytes) -> list[int]:
    """Bytes -> 6-bit values MSB first (zero-padded) -> Gray code = SF6 chirp shifts on air."""
    v, n = int.from_bytes(b, "big"), len(b) * 8
    pad = (-n) % 6
    v <<= pad
    return [gray((v >> (6 * i)) & 0x3F) for i in reversed(range((n + pad) // 6))]

def from_symbols(syms: list[int], nbytes: int) -> bytes:
    v = 0
    for s in syms:
        v = (v << 6) | ungray(s)
    return (v >> (len(syms) * 6 - nbytes * 8)).to_bytes(nbytes, "big")

PREAMBLE = ("UP", "UP", "DOWN")   # two base up-chirps, one down-chirp: timing + frequency offset
