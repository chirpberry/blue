# Lweb3 wire 0xC1 (v1.1, frozen)

One 18-byte header across sound (6th Band), BLE and LoRa.

- Frame: `HEADER 18 | KEY_LEN 1 | BODY 0..63 | TAG 4`, 23 to 86 bytes.
- ChaCha20 + BLAKE2s-32, encrypt-then-MAC; per-hop CRC-16 / BLAKE2s-16.
- X25519 pairing with a 6-digit code; SRC_ID bound to the key.
- DM ports: link 0x06, chat 0x09, chirp send 0x0A, listen 0x0B, webhook 0x0C, video 0x0D, telemetry 0x0E, Lua RPC 0x40, Lua control 0x41.

Files
- `spec/lweb3-wire18-c1-v1.1.md`: the frozen spec
- `lweb3_wire18_c1.py`: Python reference
- `test_wire18_c1.py`: run `python3 test_wire18_c1.py` (needs `cryptography`), 41 tests
- `vectors_c1.json`: test vectors
