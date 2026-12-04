# Argon2id KDF benchmark

- Date: 2026-12-04 14:33 UTC
- pwmanager: 1.0.0; argon2-cffi: 25.1.0
- Python: CPython 3.10.5
- OS: macOS-14.1-arm64-arm-64bit
- Machine: arm64; processor: arm; logical CPUs: 8
- Runs per configuration: 5 (after one warm-up run)

| Configuration | Memory | t (iterations) | p (lanes) | Min (ms) | Median (ms) |
|---|---|---|---|---|---|
| pwmanager default | 256 MiB | 4 | 4 | 170.9 | 201.6 |
| OWASP baseline | 64 MiB | 3 | 4 | 29.4 | 30.1 |

One derivation runs on every unlock attempt, so the median is the delay a user sees per master-password try and the cost an offline attacker pays per guess (on this hardware).
