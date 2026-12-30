# LWEB3 Wire 0xC1, v1.0

Date: 2026-12-30. Status: locked design; reference code `lweb3_wire18_c1.py`, 17 tests pass (`test_wire18_c1.py`), vectors in `vectors_c1.json`.
Supersedes the 16+16 line (v1.7.x, v1.8 clean sheet) as the base wire.

## 1. Frame

`HEADER 18 B | KEY_LEN 1 B | BODY 0..63 B | TAG 4 B`

- Min 23 B, max 86 B. On the 6th Band (SF6, 6 bits per 69.44 ms symbol) one byte costs 92.6 ms: header 1.67 s, max frame 7.96 s.
- All multi-byte fields big-endian.
- 18 B header = 144 bits = 24 SF6 symbols = 8 triplets = three rows of the 8x8 hex square.

## 2. Header

| Byte | Field | Notes |
|---|---|---|
| 0 | MAGIC_VER = 0xC1 | C = convergence, 1 = version |
| 1 | FLAGS hi 4 / TYPE lo 4 | |
| 2-5 | DEST_ID u32 | 0xFFFFFFFF = broadcast |
| 6-9 | SRC_ID u32 | first 4 B of BLAKE2s(public key); 0 and 0xFFFFFFFF forbidden |
| 10-11 | EPOCH u16 | wall-clock minutes mod 65,536 (wraps every 45.5 days) |
| 12-13 | SEQ u16 | per-source counter, never random |
| 14 | HOP_LIMIT hi 4 / HOP_START lo 4 | max 15; mutable |
| 15 | BAND_ID hi 4 / SNR lo 4 | snr = round((dB + 6) / 2), 0-15; mutable |
| 16-17 | HOP_CHECK u16 | acoustic: CRC-16/CCITT-FALSE over 0-15; BLE/LoRa: BLAKE2s-16 over 0-15 with K_hop; mutable |
| 18 | KEY_LEN | KEY_GEN hi 2 (generation mod 4) / BODY_LEN lo 6 (0-63) |

TYPE: 0x1 HELLO, 0x2 HELLO_ECHO, 0x3 TEXT, 0x4 DM, 0x5 ACK, 0x6 TUNNEL_REQ, 0x7 CMD (proposed), 0x8-0xF reserved.

FLAGS: 0x1 ENC, 0x2 HOP0_ACOUSTIC (originator sets; relays never change), 0x4 ACK_REQ, 0x8 URGENT.

BAND_ID: 0x0 AUTO, 0x4 AUDIBLE 4,320 Hz, 0x5 HAILING 8,575 Hz, 0x6 6TH BAND 18,000 Hz, 0x8 8TH HALF 17,150 Hz.

## 3. Keys

- One 32-byte MASTER per pair or group; a separate MESH master for hop checks.
- `K(label, G) = BLAKE2s-256(key=MASTER, msg=label | be32(G))`
  - K_enc = label "LWEB3-ENC", K_e2e = label "LWEB3-E2E", from the full generation G.
  - K_hop = label "LWEB3-HOP" from MESH and its own hop generation, on its own schedule.
- G is a persistent counter that only rises; the sender advances it before EPOCH wraps (at least every 45 days). The wire carries G mod 4.

## 4. Send (encrypt-then-MAC)

1. Nonce (12 B, never sent) = `SRC 4 | EPOCH 2 | SEQ 2 | 00 00 00 00`.
2. If ENC: BODY = ChaCha20(K_enc(G), nonce, counter 0) of the plaintext.
3. TAG = BLAKE2s-32(key = K_e2e(G), msg = header bytes 0-13 | KEY_LEN | BODY).
4. Bytes 14-17 are outside the tag because relays rewrite them.
5. Every full frame carries the TAG, including empty-body HELLO and ACK.

## 5. Relay

1. Check frame length 23-86 and HOP_CHECK. Drop on failure.
2. Drop if HOP_LIMIT = 0, else decrement.
3. Rewrite byte 15 with the outgoing band and measured SNR, recompute bytes 16-17 for the outgoing medium.
4. Never touch bytes 0-13 or 18 onward. Relays hold no K_enc or K_e2e.

## 6. Receive

1. Length 23-86 and `len == 23 + BODY_LEN`, before any crypto.
2. MAGIC 0xC1, SRC not 0 / 0xFFFFFFFF, HOP_CHECK.
3. Resolve G: `delta = (KEY_GEN - G_last mod 4) mod 4`, try `G_last + delta`; if delta = 3 also try `G_last - 1` once.
4. Verify TAG (constant time). Fail = drop, decrypt nothing.
5. Replay: per SRC, highest (EPOCH, SEQ) as a 32-bit serial number (RFC 1982) plus a 64-bit window. Out-of-order accepted once, duplicates dropped. Window resets when G advances.
6. Decrypt if ENC.

## 7. Seq persistence

Save SEQ + 64 to flash, count in RAM, save the next block when reached. A reboot skips at most 64 numbers and never repeats a nonce.

## 8. Ghost frame (control only, untagged by design)

54 bits = 9 SF6 symbols = 0.625 s: `TYPE 4 | SNR 4 | DEST low 24 | SEQ low 14 | CRC-8` (CRC-8 = low byte of CRC-16/CCITT-FALSE over the 6-byte payload). Receiver rebuilds MAGIC, BAND and HOP0_ACOUSTIC from the physical layer. Used for ACK and HELLO_ECHO only.

## 9. Command body (TYPE 0x7, proposed)

`PORT 1 | ACTION 1 | ARGS`, big-endian, args fixed per action. Ports keep the earlier map (0x00 SOS, 0x02 meter, 0x05 mgmt, 0x40 triggers, 0x41 Lua VM). Actions keep the v1.8 dictionary (1 handshake, 2 chirp send, 3 listen, 4 video, 5 webhook); numbers never reused.

## 10. Test vectors (MASTER = 00..1f, MESH = 20..3f)

V1, encrypted TEXT "hello mesh", acoustic, G = 0, DEST A1B2C3D4, SRC 11223344, EPOCH 0x1E1E, SEQ 7:

`c133a1b2c3d4112233441e1e0007ff695a230a22ba1cbd30b8e1cbf64218ed7dc5`

Full set (V1-V5, keys, nonces, symbols) in `vectors_c1.json`.
