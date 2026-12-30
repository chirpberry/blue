"""
LWEB3 0xC1 wire, reference implementation (v1.0, 2026-12-30).

Frame: HEADER 18 B | KEY_LEN 1 B | BODY 0..63 B | TAG 4 B   (max 86 B)
Big-endian everywhere. Crypto: ChaCha20 (RFC 8439, counter 0) + keyed BLAKE2s,
encrypt-then-MAC. Python 3.10+, needs `cryptography`.
"""
from __future__ import annotations
import hashlib, hmac, struct
from dataclasses import dataclass
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

MAGIC_VER = 0xC1
HDR_LEN, KL_LEN, TAG_LEN, BODY_MAX = 18, 1, 4, 63
FRAME_MIN, FRAME_MAX = HDR_LEN + KL_LEN + TAG_LEN, HDR_LEN + KL_LEN + BODY_MAX + TAG_LEN

# TYPE (byte 1 low nibble)
TYPE_HELLO, TYPE_HELLO_ECHO, TYPE_TEXT, TYPE_DM, TYPE_ACK, TYPE_TUNNEL_REQ, TYPE_CMD = 1, 2, 3, 4, 5, 6, 7
# FLAGS (byte 1 high nibble). HOP0_ACOUSTIC is set by the originator only; relays never change it.
FLAG_ENC, FLAG_HOP0_ACOUSTIC, FLAG_ACK_REQ, FLAG_URGENT = 0x1, 0x2, 0x4, 0x8
# BAND_ID (byte 15 high nibble)
BAND_AUTO, BAND_AUDIBLE, BAND_HAILING, BAND_6TH, BAND_8TH_HALF = 0x0, 0x4, 0x5, 0x6, 0x8

BROADCAST = 0xFFFFFFFF
BAD_SRC = (0x00000000, 0xFFFFFFFF)


class Reject(Exception):
    pass


# ---------------- keys ----------------
def _kdf(master: bytes, label: bytes, gen: int) -> bytes:
    return hashlib.blake2s(label + struct.pack(">I", gen), key=master, digest_size=32).digest()

def k_enc(master: bytes, gen: int) -> bytes:  return _kdf(master, b"LWEB3-ENC", gen)
def k_e2e(master: bytes, gen: int) -> bytes:  return _kdf(master, b"LWEB3-E2E", gen)
def k_hop(mesh_master: bytes, hop_gen: int) -> bytes: return _kdf(mesh_master, b"LWEB3-HOP", hop_gen)

def src_from_pubkey(pub: bytes) -> int:
    """SRC_ID = first 4 bytes of BLAKE2s(pubkey); 0 and FFFFFFFF are re-hashed."""
    h = pub
    while True:
        h = hashlib.blake2s(h, digest_size=32).digest()
        s = int.from_bytes(h[:4], "big")
        if s not in BAD_SRC:
            return s


# ---------------- checks ----------------
def crc16_ccitt(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc

def hop_check(first16: bytes, hop_key: bytes | None) -> int:
    """Bytes 16-17. Acoustic (no key): CRC-16/CCITT-FALSE. BLE/LoRa: BLAKE2s-16 with K_hop."""
    if hop_key is None:
        return crc16_ccitt(first16)
    return int.from_bytes(hashlib.blake2s(first16, key=hop_key, digest_size=2).digest(), "big")

def nonce(src: int, epoch: int, seq: int) -> bytes:
    return struct.pack(">IHH", src, epoch, seq) + b"\x00" * 4

def chacha20(key: bytes, nonce12: bytes, data: bytes) -> bytes:
    full = struct.pack("<I", 0) + nonce12            # RFC 8439 counter 0
    return Cipher(algorithms.ChaCha20(key, full), mode=None).encryptor().update(data)

def e2e_tag(key: bytes, hdr: bytes, key_len: int, ct: bytes) -> bytes:
    """BLAKE2s-32 over header bytes 0-13 | KEY_LEN | ciphertext. Bytes 14-17 excluded (relays rewrite them)."""
    return hashlib.blake2s(hdr[:14] + bytes([key_len]) + ct, key=key, digest_size=4).digest()


# ---------------- header ----------------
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


# ---------------- send ----------------
def build(h: Header, body: bytes, master: bytes, gen: int, hop_key: bytes | None) -> bytes:
    if len(body) > BODY_MAX:
        raise ValueError("body > 63")
    if h.src in BAD_SRC:
        raise ValueError("bad src")
    key_len = ((gen & 0x3) << 6) | len(body)
    ct = chacha20(k_enc(master, gen), nonce(h.src, h.epoch, h.seq), body) if h.flags & FLAG_ENC else body
    f16 = h.first16()
    hdr = f16 + struct.pack(">H", hop_check(f16, hop_key))
    return hdr + bytes([key_len]) + ct + e2e_tag(k_e2e(master, gen), hdr, key_len, ct)


# ---------------- relay ----------------
def relay(frame: bytes, hop_key_in: bytes | None, hop_key_out: bytes | None,
          band_out: int, snr_db: float) -> bytes | None:
    """Verify hop check, decrement hop limit, rewrite bytes 14-17. Never touches bytes 0-13 or 18+."""
    if not FRAME_MIN <= len(frame) <= FRAME_MAX:
        return None
    if int.from_bytes(frame[16:18], "big") != hop_check(frame[:16], hop_key_in):
        return None
    lim, start = frame[14] >> 4, frame[14] & 0xF
    if lim == 0:
        return None
    f16 = frame[:14] + bytes([((lim - 1) << 4) | start, ((band_out & 0xF) << 4) | snr_to_nib(snr_db)])
    return f16 + struct.pack(">H", hop_check(f16, hop_key_out)) + frame[18:]


# ---------------- receive ----------------
class Peer:
    """Per-SRC state: last generation and (epoch, seq) replay window of 64."""
    def __init__(self, gen: int = 0):
        self.gen, self.hi, self.mask = gen, None, 0

    def _key(self, e: int, q: int) -> int:
        return (e << 16) | q

    def replay_ok(self, e: int, q: int) -> bool:
        k = self._key(e, q)
        if self.hi is None:
            return True
        d = (k - self.hi) & 0xFFFFFFFF                # RFC 1982 serial compare, 32-bit
        if d and d < 0x80000000:
            return True
        back = (self.hi - k) & 0xFFFFFFFF
        return back < 64 and not (self.mask >> back) & 1

    def accept(self, e: int, q: int) -> None:
        k = self._key(e, q)
        if self.hi is None:
            self.hi, self.mask = k, 1
            return
        d = (k - self.hi) & 0xFFFFFFFF
        if d and d < 0x80000000:
            self.mask = ((self.mask << d) | 1) & ((1 << 64) - 1) if d < 64 else 1
            self.hi = k
        else:
            self.mask |= 1 << ((self.hi - k) & 0xFFFFFFFF)


def open_frame(frame: bytes, master: bytes, peer: Peer, hop_key: bytes | None):
    # 1. length before any crypto
    if not FRAME_MIN <= len(frame) <= FRAME_MAX:
        raise Reject("bad_length")
    key_len = frame[18]
    n = key_len & 0x3F
    if len(frame) != FRAME_MIN + n:
        raise Reject("len_mismatch")
    # 2. header + hop check
    h = Header.parse(frame)
    if h.src in BAD_SRC:
        raise Reject("bad_src")
    if int.from_bytes(frame[16:18], "big") != hop_check(frame[:16], hop_key):
        raise Reject("hop_check")
    # 3. resolve generation forward (0..3 steps), grace one back
    gm = key_len >> 6
    delta = (gm - (peer.gen & 3)) & 3
    cands = [peer.gen + delta] + ([peer.gen - 1] if delta == 3 and peer.gen > 0 else [])
    ct, tag = frame[19:19 + n], frame[19 + n:]
    gen = next((g for g in cands
                if hmac.compare_digest(e2e_tag(k_e2e(master, g), frame, key_len, ct), tag)), None)
    if gen is None:
        raise Reject("tag")
    # 4. replay (reset window on a new generation)
    if gen > peer.gen:
        peer.gen, peer.hi, peer.mask = gen, None, 0
    if gen == peer.gen and not peer.replay_ok(h.epoch, h.seq):
        raise Reject("replay")
    if gen == peer.gen:
        peer.accept(h.epoch, h.seq)
    # 5. decrypt
    body = chacha20(k_enc(master, gen), nonce(h.src, h.epoch, h.seq), ct) if h.flags & FLAG_ENC else ct
    return h, gen, body


# ---------------- ghost frame (54 bits, 9 SF6 symbols, untagged) ----------------
def ghost_pack(ptype: int, snr_nib: int, dest: int, seq: int) -> int:
    p = ((ptype & 0xF) << 42) | ((snr_nib & 0xF) << 38) | ((dest & 0xFFFFFF) << 14) | (seq & 0x3FFF)
    return (p << 8) | (crc16_ccitt(p.to_bytes(6, "big")) & 0xFF)

def ghost_unpack(w: int):
    p = w >> 8
    if crc16_ccitt(p.to_bytes(6, "big")) & 0xFF != w & 0xFF:
        raise Reject("ghost_crc")
    return (p >> 42) & 0xF, (p >> 38) & 0xF, (p >> 14) & 0xFFFFFF, p & 0x3FFF

def to_symbols(b: bytes) -> list[int]:
    """Bytes -> 6-bit SF6 symbols (hex codes 0x00-0x3F), MSB first. 18 B -> 24 symbols."""
    v, n = int.from_bytes(b, "big"), len(b) * 8
    pad = (-n) % 6
    v <<= pad
    return [(v >> (6 * i)) & 0x3F for i in reversed(range((n + pad) // 6))]
