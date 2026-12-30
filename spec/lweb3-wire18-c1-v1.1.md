# LWEB3 Wire 0xC1, v1.1 (FROZEN)

Date: 2026-12-30. Status: **frozen**. The 18-byte header, KEY_LEN, tag and crypto are unchanged from v1.0 and will not change. New features go into port bodies only.
Reference: `lweb3_wire18_c1.py` (Python). Tests: `test_wire18_c1.py`, 41 pass. Vectors: `vectors_c1.json`.
Scope: communication, speed and design. Utility metering is a separate wire; port 0x02 stays reserved for it.

## 1. Frame

`HEADER 18 B | KEY_LEN 1 B | BODY 0..63 B | TAG 4 B` = 23..86 B. Big-endian everywhere.
6th Band: SF6 symbol 69.44 ms, 6 bits; one byte = 92.6 ms. Header 1.67 s; max frame 7.96 s.

## 2. Header

| Byte | Field | Notes |
|---|---|---|
| 0 | MAGIC_VER 0xC1 | |
| 1 | FLAGS hi 4 / TYPE lo 4 | |
| 2-5 | DEST_ID u32 | 0xFFFFFFFF broadcast |
| 6-9 | SRC_ID u32 | from public key (section 4); 0 and 0xFFFFFFFF forbidden |
| 10-11 | EPOCH u16 | wall-clock minutes mod 65,536; 0 = node has no clock |
| 12-13 | SEQ u16 | per-source counter, never random, saved in blocks of 64 |
| 14 | HOP_LIMIT hi 4 / HOP_START lo 4 | mutable |
| 15 | BAND_ID hi 4 / SNR lo 4 | snr = round((dB + 6) / 2); mutable |
| 16-17 | HOP_CHECK | acoustic CRC-16/CCITT-FALSE; BLE/LoRa BLAKE2s-16 with K_hop; over bytes 0-15; mutable |
| 18 | KEY_LEN | KEY_GEN hi 2 (G mod 4) / BODY_LEN lo 6 |

TYPE: 0x1 HELLO, 0x2 HELLO_ECHO, 0x3 TEXT, 0x4 DM, 0x5 ACK, 0x6 TUNNEL_REQ, 0x7-0xF reserved.
FLAGS: 0x1 ENC, 0x2 HOP0_ACOUSTIC (originator only; relays never change it), 0x4 ACK_REQ, 0x8 URGENT.
BAND_ID: 0x0 AUTO, 0x4 AUDIBLE 4,320 Hz, 0x5 HAILING 8,575 Hz, 0x6 6TH BAND 18,000 Hz, 0x8 8TH HALF 17,150 Hz.

## 3. Crypto

- `K(label, G) = BLAKE2s-256(key = MASTER, msg = label | be32(G))`: K_enc "LWEB3-ENC", K_e2e "LWEB3-E2E". K_hop "LWEB3-HOP" from the MESH master on its own schedule.
- G only rises, advanced at least every 45 days; the wire carries G mod 4. Receiver tries G_last + delta (delta 0..3), and G_last - 1 once when delta = 3.
- Nonce (12 B, never sent): `SRC 4 | EPOCH 2 | SEQ 2 | 00 00 00 00`.
- Send: ChaCha20 (RFC 8439, counter 0) with K_enc when ENC; then TAG = BLAKE2s-32(K_e2e, header 0-13 | KEY_LEN | body). Every frame carries the TAG.
- Receive order: length (23-86 and = 23 + BODY_LEN), magic, SRC, hop check, TAG, replay, decrypt.

## 4. Identity and pairing

- Each node has one X25519 key pair. `SRC_ID` = first 4 B of BLAKE2s-256(public key), re-hashed while it is 0 or 0xFFFFFFFF (deterministic, so receivers check it the same way).
- **HELLO (0x1)**: broadcast, ENC off, body = sender public key (32 B), 55 B frame (5.1 s). BAND_ID = band it wants. TAG key = published `HELLO_KEY = BLAKE2s-256("LWEB3-HELLO")` with G = 0 (catches damage only). Receiver MUST check SRC_ID matches the key.
- **HELLO_ECHO (0x2)**: to the HELLO's SRC, body = responder public key (32 B), 55 B frame. Both derive `MASTER = BLAKE2s-256(key = X25519 shared secret, msg = "LWEB3-MASTER" | lower key | higher key)` (keys sorted bytewise). The echo's TAG uses K_e2e(MASTER, 0), so a valid echo proves the responder holds the key.
- **SAS**: both screens show `BLAKE2s-24(key = MASTER, "LWEB3-SAS") mod 1,000,000` as 6 digits. A match rules out a swapped key.

## 5. Replay

Per SRC and per generation (current and previous kept): highest SEQ plus a 64-bit window, compared as 16-bit serial numbers. Newer SEQ accepted; within the last 64 accepted once; older dropped. EPOCH is only a guard: if both sides have a clock (EPOCH not 0), it must be within +/-5 minutes of the last accepted EPOCH. A sender clock stepping back a minute no longer drops frames.

## 6. Relay

Check length and HOP_CHECK; drop at HOP_LIMIT 0, else decrement; rewrite byte 15 and bytes 16-17 for the outgoing medium. Never touch bytes 0-13 or 18 onward. Relays hold no K_enc or K_e2e. Best SNR relays first (delay (15 - SNR) slots of 69.44 ms); others stay quiet once they decode the same SRC/EPOCH/SEQ. Hearing your own frame relayed counts as an implicit ACK.

## 7. Bodies

| Type | Body | Frame |
|---|---|---|
| HELLO | public key 32 | 55 B |
| HELLO_ECHO | public key 32 | 55 B |
| TEXT | UTF-8, 1-63, group key | 24-86 B |
| DM | PORT 1 + layout (section 8), pair key | 25-86 B |
| ACK | ACKED_EPOCH 2, ACKED_SEQ 2 | 27 B |
| TUNNEL_REQ | TARGET_BAND 1, HOLD_SEC 1; both jump on the tagged ACK, fall back to hailing after HOLD_SEC of silence | 25 B |

## 8. DM ports

| Port | Name | Layout | Body |
|---|---|---|---|
| 0x00 | SOS | reserved, unchanged | |
| 0x02 | Meter | reserved for the meter wire | |
| 0x06 | PHY hyperlink | `[FLAGS 4: AutoJump, FetchOnTap, HasDest, HasHash \| BAND 4] TARGET_PORT [DEST 4] [APP_HASH 8] LABEL 0-16` | 3-31 |
| 0x09 | Chat | UTF-8 | 1+0..62 |
| 0x0A | Chirp send | `[BAND 4 \| REPEAT 4] [SYMBOL 6 \| MODE 2: CW, up, down, FSK] DUR_10ms GAP_10ms GAIN_%` | 6 |
| 0x0B | Listen | `[BAND 4 \| FLAGS 4: forward, record SNR, stay awake, auto-ACK] WINDOW_s FWD_DEST_LO16` (window 0 = cancel; new listen replaces old) | 5 |
| 0x0C | Webhook | `TEMPLATE_ID ARG0 i16 ARG1 i16 [TAG 6]`; gateway uses SRC/EPOCH/SEQ as idempotency key | 6 or 12 |
| 0x0D | Video | `[CAM 2 \| RES 3 \| STORE 3] CLIP_s PREBUF_s EVENT_TAG u16 WEBHOOK_ID u16` | 8 |
| 0x0E | Telemetry | section 9 | 2-18 |
| 0x0F | spare | | |
| 0x40 | Lua RPC | `[SLOT 4 \| FUNC 4] ARGC` then args `type 1 + value` (nil, bool 1, i16, i32, str len+bytes). Replaces the old CBOR meaning of 0x40 on this wire. | 3-63 |
| 0x41 | Lua control | `OP (1 run, 2 stop, 3 event) APP_HASH 8 [EVENT 1]`. Code never travels on this wire; apps load over BLE or the gate. | 10-11 |

AutoJump is honored only from a paired DM (not broadcast); otherwise the link waits for a tap. APP_HASH = BLAKE2s-64 of the app bundle.

## 9. Telemetry (0x0E)

`PORT | [EXT_TYPE 4 | BASE_MASK 4] | base fields in bit order | extension`

Base: b0 battery 1 B = (mV - 1800) / 10; b1 temp i16 = degC x 100; b2 humidity 1 B = %RH x 2; b3 counter u32.

| EXT | Profile | Bytes |
|---|---|---|
| 0x0 | none | 0 |
| 0x1 | GNSS: lat i24, lon i24, alt (m+100)/10, [fix 2 \| knots 6] | 8 |
| 0x2 | Air: pressure (hPa-800)x100, eCO2 ppm, TVOC, [smoke \| CO \| VOC index 6] | 6 |
| 0x3 | Motion: peak g x3 (1/16 g), pitch, roll, [tamper \| freefall \| shock \| duty 5] | 6 |
| 0x4 | Mesh survey: noise dB, [busiest band \| peak SNR], best neighbor lo16, neighbor count | 5 |
| 0x5 | Soil/solar: moisture x2, soil temp x100, log-lux, [UV \| leaf wet], charge 5 mA | 6 |
| 0x6 | TinyML: model, class, [conf \| margin], duration 100 ms | 4 |
| 0x7 | I/O: outputs, inputs, faults, last actor lo8 | 4 |
| 0x8 | Delta batch (needs temp): `[INTERVAL_min 5 \| COUNT 3]` then COUNT int8 temp deltas in 0.1 degC | 1 + 1..7 |
| 0x9-0xF | reserved | |

Length is always 2 + base(mask) + ext, checked before use. Example: battery heartbeat 3 B (26 B frame, 2.4 s); 8 temperature readings in 13 B instead of 8 frames.

## 10. On the air (6th Band)

- Preamble: two base up-chirps, then one down-chirp (symbol timing and frequency offset together).
- Bytes split into 6-bit values MSB first (last one zero-padded), each Gray-coded (`s ^ (s >> 1)`), sent as the SF6 chirp shift. An off-by-one bin slip costs one bit.
- Raised-cosine edges on each symbol. No cyclic prefix (it would add 33% airtime).
- BLE: frame bytes in extended advertising. LoRa: frame bytes as the payload. 86 B fits both.

## 11. Ghost frame (paired peers only, untagged by design)

54 bits = 9 SF6 symbols = 0.625 s: `TYPE 4 | SNR 4 | DEST low 24 | SEQ low 14 | CRC-8`. Hop-level ACK and HELLO_ECHO pacing only.

## 12. Vectors (MASTER 00..1f, MESH 20..3f)

- V1 (unchanged from v1.0): `c133a1b2c3d4112233441e1e0007ff695a230a22ba1cbd30b8e1cbf64218ed7dc5`
- V2 pairing, private keys 01.. and 02..: SAS `760130`
- V3 telemetry delta batch: `0e83be07d0f70503fe000104f6`
- Full set in `vectors_c1.json`.

## Changes from v1.0

- Replay: SEQ-primary with +/-5 min EPOCH guard; separate window for the previous generation (v1.0 dropped frames when a sender clock stepped back, and skipped the replay check for previous-generation frames).
- Added: pairing, all type bodies, DM ports, telemetry, Gray symbols and up/down preamble.
- Dropped: proposed TYPE 0x7 CMD (commands ride in DM).
