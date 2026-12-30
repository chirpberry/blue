import json
from lweb3_wire18_c1 import *

MASTER = bytes(range(32))                 # public test pattern 00..1f
MESH = bytes(range(0x20, 0x40))           # public test pattern 20..3f
HOPK = k_hop(MESH, 0)
SRC = 0x11223344
DST = 0xA1B2C3D4
vectors = {}
fails = 0

def check(name, cond):
    global fails
    print(("ok   " if cond else "FAIL ") + name)
    fails += 0 if cond else 1

def hx(b): return b.hex()

# V1: encrypted TEXT, acoustic hop check, gen 0
h = Header(TYPE_TEXT, FLAG_ENC | FLAG_HOP0_ACOUSTIC, DST, SRC, epoch=0x1E1E, seq=7, band=BAND_6TH, snr_nib=snr_to_nib(12.0))
f1 = build(h, b"hello mesh", MASTER, gen=0, hop_key=None)
vectors["V1_text_enc_acoustic_gen0"] = dict(frame=hx(f1), header=hx(f1[:18]), key_len=f1[18],
    nonce=hx(nonce(SRC, 0x1E1E, 7)), k_enc=hx(k_enc(MASTER, 0)), k_e2e=hx(k_e2e(MASTER, 0)),
    plaintext="hello mesh", tag=hx(f1[-4:]), symbols=to_symbols(f1[:18]))
p = Peer(); hh, g, body = open_frame(f1, MASTER, p, None)
check("V1 round trip", body == b"hello mesh" and g == 0 and len(f1) == 33)
check("V1 header is 24 SF6 symbols", len(to_symbols(f1[:18])) == 24)
try: open_frame(f1, MASTER, p, None); check("V1 replay rejected", False)
except Reject as e: check("V1 replay rejected", str(e) == "replay")

# V2: empty-body HELLO, broadcast, RF hop MAC, gen 5 (KEY_GEN = 1)
h2 = Header(TYPE_HELLO, 0, BROADCAST, SRC, epoch=100, seq=1, band=BAND_AUTO)
f2 = build(h2, b"", MASTER, gen=5, hop_key=HOPK)
vectors["V2_hello_empty_rf_gen5"] = dict(frame=hx(f2), key_len=f2[18], k_hop=hx(HOPK), tag=hx(f2[-4:]))
check("V2 KEY_GEN = 5 mod 4", f2[18] >> 6 == 1 and f2[18] & 0x3F == 0 and len(f2) == 23)
p2 = Peer(gen=4); _, g2, b2 = open_frame(f2, MASTER, p2, HOPK)
check("V2 resolves gen 5 from last 4", g2 == 5 and b2 == b"")

# V3: relay rewrites 14-17, tag still verifies; bridge acoustic -> RF
r = relay(f1, None, HOPK, BAND_HAILING, 3.0)
vectors["V3_relayed_V1_to_rf"] = dict(frame=hx(r))
check("V3 relay keeps bytes 0-13 and 18+", r[:14] == f1[:14] and r[18:] == f1[18:])
check("V3 hop limit 15 -> 14", r[14] >> 4 == 14)
_, _, b3 = open_frame(r, MASTER, Peer(), HOPK)
check("V3 relayed frame opens", b3 == b"hello mesh")

# Tamper and length checks
bad = bytearray(f1); bad[20] ^= 1; bad[16:18] = f1[16:18]
try: open_frame(bytes(bad), MASTER, Peer(), None); check("tampered body rejected", False)
except Reject as e: check("tampered body rejected", str(e) == "tag")
bad = bytearray(f1); bad[1] ^= FLAG_HOP0_ACOUSTIC << 4
bad[16:18] = crc16_ccitt(bytes(bad[:16])).to_bytes(2, "big")
try: open_frame(bytes(bad), MASTER, Peer(), None); check("flipped HOP0_ACOUSTIC rejected", False)
except Reject as e: check("flipped HOP0_ACOUSTIC rejected", str(e) == "tag")
bad = bytearray(f1); bad[18] = (bad[18] & 0xC0) | 63
try: open_frame(bytes(bad), MASTER, Peer(), None); check("LEN mismatch rejected before crypto", False)
except Reject as e: check("LEN mismatch rejected before crypto", str(e) == "len_mismatch")
try: build(h, b"x" * 64, MASTER, 0, None); check("body 64 refused", False)
except ValueError: check("body 64 refused", True)
check("max frame 86 B", len(build(h, b"x" * 63, MASTER, 0, None)) == 86)

# Replay window: out-of-order accepted once
p = Peer()
frames = [build(Header(TYPE_TEXT, 0, DST, SRC, 50, s), b"", MASTER, 0, None) for s in (10, 12, 11, 11, 9)]
res = []
for fr in frames:
    try: open_frame(fr, MASTER, p, None); res.append(True)
    except Reject: res.append(False)
check("replay window 10,12,11 ok; 11 dup, 9 ok", res == [True, True, True, False, True])
old = build(Header(TYPE_TEXT, 0, DST, SRC, 49, 0), b"", MASTER, 0, None)
try: open_frame(old, MASTER, p, None); check("older epoch beyond window rejected", False)
except Reject: check("older epoch beyond window rejected", True)

# Ghost frame
w = ghost_pack(TYPE_ACK, 9, DST, 7)
vectors["V4_ghost_ack"] = dict(word54=hex(w), symbols=[(w >> (6 * i)) & 0x3F for i in reversed(range(9))])
check("ghost round trip", ghost_unpack(w) == (TYPE_ACK, 9, DST & 0xFFFFFF, 7) and w < (1 << 54))

# SRC from pubkey
s = src_from_pubkey(bytes(32))
vectors["V5_src_from_zero_pubkey"] = hex(s)
check("src never 0 or FFFFFFFF", s not in BAD_SRC)

json.dump(vectors, open("vectors_c1.json", "w"), indent=1)
print(f"\n{'ALL PASS' if not fails else str(fails) + ' FAILED'}")
