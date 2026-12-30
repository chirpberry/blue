# Lweb3 wire 0xC1

The Lweb3 convergence wire: one 18-byte header across sound (6th Band), BLE and LoRa.

- Frame: `HEADER 18 | KEY_LEN 1 | BODY 0..63 | TAG 4`, max 86 bytes.
- ChaCha20 + BLAKE2s-32, encrypt-then-MAC; per-hop CRC-16 / BLAKE2s-16.
- Spec: `spec/lweb3-wire18-c1-v1.0.md`
- Reference: `lweb3_wire18_c1.py`
- Tests: `python3 test_wire18_c1.py` (needs `cryptography`)
- Vectors: `vectors_c1.json`
