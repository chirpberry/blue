import json
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from lweb3_wire18_c1 import *

MASTER = bytes(range(32))
MESH = bytes(range(0x20, 0x40))
HOPK = k_hop(MESH, 0)
SRC, DST = 0x11223344, 0xA1B2C3D4
V, fails = {}, 0

def check(name, cond):
    global fails
    print(("ok   " if cond else "FAIL ") + name)
    fails += 0 if cond else 1

def rejects(fn, reason):
    try: fn(); return False
    except Reject as e: return str(e) == reason

def hx(b): return b.hex()

# --- frame basics (unchanged from v1.0) ---
h = Header(TYPE_TEXT, FLAG_ENC | FLAG_HOP0_ACOUSTIC, DST, SRC, 0x1E1E, 7, snr_nib=snr_to_nib(12.0))
f1 = build(h, b"hello mesh", MASTER, 0, None)
check("v1.0 vector unchanged", hx(f1) == "c133a1b2c3d4112233441e1e0007ff695a230a22ba1cbd30b8e1cbf64218ed7dc5")
V["V1_text_enc_acoustic_gen0"] = dict(frame=hx(f1), symbols_gray=to_symbols(f1[:18]))
p = Peer(); _, g, body = open_frame(f1, MASTER, p, None)
check("round trip", body == b"hello mesh")
check("replay rejected", rejects(lambda: open_frame(f1, MASTER, p, None), "replay"))
r = relay(f1, None, HOPK, BAND_HAILING, 3.0)
check("relay rewrites 14-17 only", r[:14] == f1[:14] and r[18:] == f1[18:] and r[14] >> 4 == 14)
check("relayed frame opens", open_frame(r, MASTER, Peer(), HOPK)[2] == b"hello mesh")
bad = bytearray(f1); bad[20] ^= 1
check("tamper rejected", rejects(lambda: open_frame(bytes(bad), MASTER, Peer(), None), "tag"))
bad = bytearray(f1); bad[18] = (bad[18] & 0xC0) | 63
check("LEN mismatch before crypto", rejects(lambda: open_frame(bytes(bad), MASTER, Peer(), None), "len_mismatch"))
check("max frame 86", len(build(h, b"x" * 63, MASTER, 0, None)) == 86)

# --- replay fix: SEQ-primary, EPOCH guard +/-5 ---
def fr(e, s, gen=0): return build(Header(TYPE_TEXT, 0, DST, SRC, e, s), b"", MASTER, gen, None)
p = Peer()
seq_results = []
for e, s in [(100, 10), (99, 11), (100, 13), (100, 12), (100, 12), (101, 9)]:
    try: open_frame(fr(e, s), MASTER, p, None); seq_results.append(True)
    except Reject: seq_results.append(False)
check("clock steps back 1 min, frame still accepted", seq_results[1] is True)
check("out of order once, duplicate dropped", seq_results[2:5] == [True, True, False])
check("older seq inside window accepted once", seq_results[5] is True)
check("epoch 10 min off rejected", rejects(lambda: open_frame(fr(112, 20), MASTER, p, None), "replay"))
check("seq 64 behind rejected", rejects(lambda: open_frame(fr(100, 13 - 64), MASTER, p, None), "replay"))
p0 = Peer(); open_frame(fr(0, 5), MASTER, p0, None)
check("no-clock node (epoch 0) works", open_frame(fr(0, 6), MASTER, p0, None)[0].seq == 6)

# --- generations: previous gen keeps its own window ---
p = Peer(gen=0)
open_frame(fr(50, 1, gen=1), MASTER, p, None)
late = fr(50, 2, gen=0)
check("late gen-0 frame after rotation accepted once", open_frame(late, MASTER, p, None)[1] == 0)
check("...and its replay rejected", rejects(lambda: open_frame(late, MASTER, p, None), "replay"))
f2 = build(Header(TYPE_HELLO, 0, BROADCAST, SRC, 100, 1), b"", MASTER, 5, HOPK)
check("gen 5 resolves from 4", open_frame(f2, MASTER, Peer(gen=4), HOPK)[1] == 5)

# --- pairing ---
skA = X25519PrivateKey.from_private_bytes(bytes([1]) * 32)
skB = X25519PrivateKey.from_private_bytes(bytes([2]) * 32)
fh = hello(skA, 200, 1)
hA, pkA = open_hello(fh)
check("HELLO is 55 B, carries key, SRC = hash(key)", len(fh) == 55 and hA.src == src_from_pubkey(pub_bytes(skA)))
fake = build(Header(TYPE_HELLO, FLAG_HOP0_ACOUSTIC, BROADCAST, 0x12345678, 200, 1), pkA, HELLO_KEY, 0, None)
check("HELLO claiming another SRC rejected (tag is public, so key binding matters)", rejects(lambda: open_hello(fake), "src_not_key"))
fe, mB = hello_echo(skB, pkA, 200, 1)
_, mA = open_echo(fe, skA)
check("both sides derive same master", mA == mB and len(fe) == 55)
check("same 6-digit code on both screens", sas(mA) == sas(mB) and len(sas(mA)) == 6)
skM = X25519PrivateKey.from_private_bytes(bytes([3]) * 32)
fm, _ = hello_echo(skM, pkA, 200, 2)   # attacker answers
check("MITM echo gives different code", sas(open_echo(fm, skA)[1]) != sas(mA))
V["V2_pairing"] = dict(skA="01"*32, skB="02"*32, hello=hx(fh), echo=hx(fe), master=hx(mA), sas=sas(mA),
                       hello_key=hx(HELLO_KEY))

# --- bodies ---
check("ACK body 4 B, frame 27 B", len(build(Header(TYPE_ACK, 0, DST, SRC, 1, 1), ack_body(0x1E1E, 7), MASTER, 0, None)) == 27)
check("TUNNEL_REQ frame 25 B", len(build(Header(TYPE_TUNNEL_REQ, 0, DST, SRC, 1, 1), tunnel_body(BAND_6TH, 60), MASTER, 0, None)) == 25)
check("chat", chat("hi") == b"\x09hi")
check("chirp send 6 B", len(chirp_send(BAND_6TH, 3, 0x13, 1, 50, 20, 80)) == 6)
check("listen 5 B", len(listen(BAND_HAILING, 0x1, 30, 0xBEEF)) == 5)
check("webhook 6 / 12 B", len(webhook(4, 23, -1)) == 6 and len(webhook(4, 23, -1, b"ABCDEF")) == 12)
check("video 8 B", len(video(0, 2, 0x3, 10, 5, 0x1234, 7)) == 8)

# --- telemetry ---
t = telemetry(batt_mv=3700)
check("battery heartbeat 3 B", len(t) == 3 and parse_telemetry(t)["batt"] == 3700)
t = telemetry(batt_mv=3700, temp_c=21.5, humid_pct=40.5)
d = parse_telemetry(t)
check("batt+temp+humid 6 B", len(t) == 6 and d["temp"] == 21.5 and d["humid"] == 40.5)
t = telemetry(batt_mv=3700, temp_c=21.5, ext=0x1, ext_bytes=bytes(8))
check("GNSS profile +8", len(t) == 13 and parse_telemetry(t)["ext"] == 1)
t = telemetry(batt_mv=3700, temp_c=20.0, ext=EXT_DELTA, deltas_c=[0.5, 0.3, -0.2, 0, 0.1, 0.4, -1.0], interval_min=30)
d = parse_telemetry(t)
check("delta batch: 8 readings in 13 B", len(t) == 13 and len(d["temp_series"]) == 8 and d["temp_series"][-1] == 20.1)
V["V3_telemetry_delta"] = hx(t)

# --- link and Lua ---
lk = link(BAND_6TH, PORT_LUA_RPC, LINK_AUTOJUMP, node=DST, hash8=app_hash(b"app"), label="Greenhouse")
check("hyperlink 15 B + label", len(lk) == 15 + 10)
check("AutoJump refused on broadcast", not autojump_allowed(Header(TYPE_TEXT, 0, BROADCAST, SRC, 0, 0), lk))
check("AutoJump allowed on paired DM", autojump_allowed(Header(TYPE_DM, FLAG_ENC, DST, SRC, 0, 0), lk))
check("lua rpc slot[2].set_valve(1,30) = 9 B", len(lua_rpc(2, 1, 1, 30)) == 9)
check("lua ctl run by hash 10 B", len(lua_ctl(LUA_RUN, app_hash(b"app"))) == 10)

# --- symbols ---
syms = to_symbols(f1[:18])
check("header = 24 Gray symbols, round trip", len(syms) == 24 and from_symbols(syms, 18) == f1[:18])
check("Gray: adjacent shifts differ by 1 bit", all(bin(gray(i) ^ gray(i + 1)).count("1") == 1 for i in range(63)))
w = ghost_pack(TYPE_ACK, 9, DST, 7)
check("ghost frame round trip", ghost_unpack(w) == (TYPE_ACK, 9, DST & 0xFFFFFF, 7))

json.dump(V, open("vectors_c1.json", "w"), indent=1)
print(f"\n{'ALL PASS' if not fails else str(fails) + ' FAILED'}")
