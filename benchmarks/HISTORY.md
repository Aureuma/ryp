# Benchmark history

One record per run of the [`benchmark`](../.github/workflows/benchmark.yml) workflow, newest last.
Records are only added, never changed.

How to read the numbers:

- They come from shared GitHub-hosted machines and vary from run to run. Each one is the median of
  repeated runs of the `ryp` program, not a single run. More is better.
- "Same run" compares with the baseline code, built and timed on the same machine in alternating
  rounds. This is the reliable comparison, and the one that a release must pass.
- "Since BASELINE record" and "Since previous record" compare with stored numbers. They are shown only
  if the runner and its CPU model are the same, and even then include the difference between machines.
- A release stops if any metric is more than 20 % below the baseline code. That is a smoke alarm, not
  proof: a smaller slowdown passes, and noise can set it off.
- The input is enwik9, or its first bytes for the smaller sizes. Records before the first
  "BASELINE v0.10.0 on enwik9" used random data of up to 256 MiB instead, and speeds in MiB/s.
- Files are in memory. "Files" metrics handle many files in one process, and "stream" metrics one
  input. The password metrics are mostly the deliberate cost of Argon2id.
- The programs are built with `cargo build --release` for GNU Linux. The released Linux binaries use
  musl and can differ.

## 2026-12-30 08:11 UTC, ryp 0.10.0, BASELINE v0.10.0

- Commit: [`ca160de81938e8b83317b3031544f006890c9748`](https://github.com/Aureuma/ryp/commit/ca160de81938e8b83317b3031544f006890c9748)
- Rust: rustc 1.101.0 (4fe83d837 2026-12-22)
- Libraries: libsodium 1.0.23, libsodium-sys-stable 1.25.0, prost 0.14.6
- Runner: ubuntu-24.04-arm, Neoverse-N2, 4 cores
- Run: https://github.com/Aureuma/ryp/actions/runs/52708715232, median of 15 rounds
- Check: none, this record is the baseline

| Metric | Median | v0.10.0 code, same run | Change, same run | Since BASELINE record | Since previous record |
|---|--:|--:|--:|--:|--:|
| Encrypt, 1 KiB files | 1308 files/s | n/a | n/a | n/a | n/a |
| Decrypt, 1 KiB files | 1345 files/s | n/a | n/a | n/a | n/a |
| Encrypt, 1 MiB files | 289 MiB/s | n/a | n/a | n/a | n/a |
| Decrypt, 1 MiB files | 293 MiB/s | n/a | n/a | n/a | n/a |
| Encrypt, 256 MiB stream | 442 MiB/s | n/a | n/a | n/a | n/a |
| Decrypt, 256 MiB stream | 443 MiB/s | n/a | n/a | n/a | n/a |
| Encrypt, 256 MiB stream, `--fast` | 2977 MiB/s | n/a | n/a | n/a | n/a |
| Decrypt, 256 MiB stream, `--fast` | 3045 MiB/s | n/a | n/a | n/a | n/a |
| Encrypt, 1 KiB stream, password | 6.8 runs/s | n/a | n/a | n/a | n/a |
| Decrypt, 1 KiB stream, password | 6.9 runs/s | n/a | n/a | n/a | n/a |
| Encrypt, 1 KiB files, public key | 1172 files/s | n/a | n/a | n/a | n/a |
| Decrypt, 1 KiB files, public key | 1204 files/s | n/a | n/a | n/a | n/a |
| Encrypt, 1 KiB files, 2 of 3 keys | 1268 files/s | n/a | n/a | n/a | n/a |
| Decrypt, 1 KiB files, 2 of 3 keys | 1309 files/s | n/a | n/a | n/a | n/a |

Other tools on the same machine, one 256 MiB file, best of three:

| Tool | Version | Data authenticated | Encrypt, MiB/s | Decrypt, MiB/s |
|---|---|---|--:|--:|
| `ryp` | 0.10.0 | yes | 442 | 443 |
| `ryp --fast` | 0.10.0 | yes | 2971 | 3046 |
| `age` | 1.1.1 | yes | 561 | 510 |
| `gpg -c` | 2.4.4 | at the end | 476 | 577 |
| `openssl enc` | 3.0.13 | no | 1232 | 1120 |

## 2026-12-30 08:17 UTC, ryp 0.10.0

- Commit: [`95e768133471d9998760cda3764d6ffaa43dc191`](https://github.com/Aureuma/ryp/commit/95e768133471d9998760cda3764d6ffaa43dc191)
- Rust: rustc 1.101.0 (4fe83d837 2026-12-22)
- Libraries: libsodium 1.0.23, libsodium-sys-stable 1.25.0, prost 0.14.6
- Runner: ubuntu-24.04-arm, Neoverse-N2, 4 cores
- Run: https://github.com/Aureuma/ryp/actions/runs/52709462093, median of 15 rounds
- Check: passed, no metric is more than 20 % below the v0.10.0 code

| Metric | Median | v0.10.0 code, same run | Change, same run | Since BASELINE record | Since previous record |
|---|--:|--:|--:|--:|--:|
| Encrypt, 1 KiB files | 1306 files/s | 1310 files/s | -0.3 % | -0.1 % | -0.1 % |
| Decrypt, 1 KiB files | 1341 files/s | 1351 files/s | -0.7 % | -0.3 % | -0.3 % |
| Encrypt, 1 MiB files | 291 MiB/s | 293 MiB/s | -0.6 % | +0.8 % | +0.8 % |
| Decrypt, 1 MiB files | 296 MiB/s | 296 MiB/s | +0.3 % | +1.2 % | +1.2 % |
| Encrypt, 256 MiB stream | 442 MiB/s | 442 MiB/s | +0.0 % | +0.1 % | +0.1 % |
| Decrypt, 256 MiB stream | 443 MiB/s | 443 MiB/s | +0.0 % | +0.0 % | +0.0 % |
| Encrypt, 256 MiB stream, `--fast` | 3003 MiB/s | 3003 MiB/s | -0.0 % | +0.9 % | +0.9 % |
| Decrypt, 256 MiB stream, `--fast` | 3059 MiB/s | 3048 MiB/s | +0.4 % | +0.5 % | +0.5 % |
| Encrypt, 1 KiB stream, password | 7.1 runs/s | 7.2 runs/s | -0.6 % | +4.5 % | +4.5 % |
| Decrypt, 1 KiB stream, password | 7.2 runs/s | 7.1 runs/s | +1.8 % | +4.2 % | +4.2 % |
| Encrypt, 1 KiB files, public key | 1221 files/s | 1209 files/s | +1.0 % | +4.2 % | +4.2 % |
| Decrypt, 1 KiB files, public key | 1252 files/s | 1240 files/s | +1.0 % | +4.0 % | +4.0 % |
| Encrypt, 1 KiB files, 2 of 3 keys | 1296 files/s | 1293 files/s | +0.3 % | +2.2 % | +2.2 % |
| Decrypt, 1 KiB files, 2 of 3 keys | 1325 files/s | 1332 files/s | -0.5 % | +1.2 % | +1.2 % |

Other tools on the same machine, one 256 MiB file, best of three:

| Tool | Version | Data authenticated | Encrypt, MiB/s | Decrypt, MiB/s |
|---|---|---|--:|--:|
| `ryp` | 0.10.0 | yes | 443 | 443 |
| `ryp --fast` | 0.10.0 | yes | 3007 | 3010 |
| `age` | 1.1.1 | yes | 550 | 504 |
| `gpg -c` | 2.4.4 | at the end | 479 | 574 |
| `openssl enc` | 3.0.13 | no | 1225 | 1135 |

## 2026-12-30 08:23 UTC, ryp 0.10.0

- Commit: [`95e768133471d9998760cda3764d6ffaa43dc191`](https://github.com/Aureuma/ryp/commit/95e768133471d9998760cda3764d6ffaa43dc191)
- Rust: rustc 1.101.0 (4fe83d837 2026-12-22)
- Libraries: libsodium 1.0.23, libsodium-sys-stable 1.25.0, prost 0.14.6
- Runner: ubuntu-24.04-arm, Neoverse-V3, 4 cores
- Run: https://github.com/Aureuma/ryp/actions/runs/52709462180, median of 15 rounds
- Check: passed, no metric is more than 20 % below the v0.10.0 code

| Metric | Median | v0.10.0 code, same run | Change, same run | Since BASELINE record | Since previous record |
|---|--:|--:|--:|--:|--:|
| Encrypt, 1 KiB files | 2277 files/s | 2274 files/s | +0.1 % | n/a | n/a |
| Decrypt, 1 KiB files | 2355 files/s | 2350 files/s | +0.2 % | n/a | n/a |
| Encrypt, 1 MiB files | 351 MiB/s | 353 MiB/s | -0.6 % | n/a | n/a |
| Decrypt, 1 MiB files | 353 MiB/s | 355 MiB/s | -0.4 % | n/a | n/a |
| Encrypt, 256 MiB stream | 511 MiB/s | 511 MiB/s | +0.0 % | n/a | n/a |
| Decrypt, 256 MiB stream | 511 MiB/s | 511 MiB/s | +0.0 % | n/a | n/a |
| Encrypt, 256 MiB stream, `--fast` | 2993 MiB/s | 2992 MiB/s | +0.0 % | n/a | n/a |
| Decrypt, 256 MiB stream, `--fast` | 3079 MiB/s | 3079 MiB/s | +0.0 % | n/a | n/a |
| Encrypt, 1 KiB stream, password | 8.3 runs/s | 8.4 runs/s | -0.8 % | n/a | n/a |
| Decrypt, 1 KiB stream, password | 8.4 runs/s | 8.4 runs/s | -0.6 % | n/a | n/a |
| Encrypt, 1 KiB files, public key | 2042 files/s | 2040 files/s | +0.1 % | n/a | n/a |
| Decrypt, 1 KiB files, public key | 2098 files/s | 2096 files/s | +0.1 % | n/a | n/a |
| Encrypt, 1 KiB files, 2 of 3 keys | 2258 files/s | 2255 files/s | +0.1 % | n/a | n/a |
| Decrypt, 1 KiB files, 2 of 3 keys | 2342 files/s | 2337 files/s | +0.2 % | n/a | n/a |

Other tools on the same machine, one 256 MiB file, best of three:

| Tool | Version | Data authenticated | Encrypt, MiB/s | Decrypt, MiB/s |
|---|---|---|--:|--:|
| `ryp` | 0.10.0 | yes | 511 | 511 |
| `ryp --fast` | 0.10.0 | yes | 3001 | 3081 |
| `age` | 1.1.1 | yes | 629 | 602 |
| `gpg -c` | 2.4.4 | at the end | 510 | 638 |
| `openssl enc` | 3.0.13 | no | 1509 | 1485 |

## 2026-12-30 08:30 UTC, ryp 0.10.0

- Commit: [`48bb2e9ed2ec05cea95f01d721638c6ffbf65e36`](https://github.com/Aureuma/ryp/commit/48bb2e9ed2ec05cea95f01d721638c6ffbf65e36)
- Rust: rustc 1.101.0 (4fe83d837 2026-12-22)
- Libraries: libsodium 1.0.23, libsodium-sys-stable 1.25.0, prost 0.14.6
- Runner: ubuntu-24.04-arm, Neoverse-N2, 4 cores
- Run: https://github.com/Aureuma/ryp/actions/runs/52711374321, median of 15 rounds
- Check: passed, no metric is more than 20 % below the v0.10.0 code

| Metric | Median | v0.10.0 code, same run | Change, same run | Since BASELINE record | Since previous record |
|---|--:|--:|--:|--:|--:|
| Encrypt, 1 KiB files | 1278 files/s | 1265 files/s | +1.0 % | -2.3 % | n/a |
| Decrypt, 1 KiB files | 1309 files/s | 1309 files/s | -0.0 % | -2.7 % | n/a |
| Encrypt, 1 MiB files | 278 MiB/s | 280 MiB/s | -0.6 % | -3.7 % | n/a |
| Decrypt, 1 MiB files | 282 MiB/s | 284 MiB/s | -0.8 % | -3.7 % | n/a |
| Encrypt, 256 MiB stream | 441 MiB/s | 441 MiB/s | -0.0 % | -0.3 % | n/a |
| Decrypt, 256 MiB stream | 441 MiB/s | 441 MiB/s | -0.1 % | -0.4 % | n/a |
| Encrypt, 256 MiB stream, `--fast` | 2979 MiB/s | 2937 MiB/s | +1.4 % | +0.1 % | n/a |
| Decrypt, 256 MiB stream, `--fast` | 3044 MiB/s | 3035 MiB/s | +0.3 % | -0.0 % | n/a |
| Encrypt, 1 KiB stream, password | 6.8 runs/s | 6.9 runs/s | -1.4 % | -0.4 % | n/a |
| Decrypt, 1 KiB stream, password | 6.7 runs/s | 6.7 runs/s | -0.1 % | -2.4 % | n/a |
| Encrypt, 1 KiB files, public key | 1172 files/s | 1164 files/s | +0.7 % | -0.0 % | n/a |
| Decrypt, 1 KiB files, public key | 1201 files/s | 1185 files/s | +1.4 % | -0.2 % | n/a |
| Encrypt, 1 KiB files, 2 of 3 keys | 1262 files/s | 1253 files/s | +0.7 % | -0.5 % | n/a |
| Decrypt, 1 KiB files, 2 of 3 keys | 1301 files/s | 1282 files/s | +1.5 % | -0.6 % | n/a |

Other tools on the same machine, one 256 MiB file, best of three:

| Tool | Version | Data authenticated | Encrypt, MiB/s | Decrypt, MiB/s |
|---|---|---|--:|--:|
| `ryp` | 0.10.0 | yes | 441 | 441 |
| `ryp --fast` | 0.10.0 | yes | 2970 | 2938 |
| `age` | 1.1.1 | yes | 558 | 509 |
| `gpg -c` | 2.4.4 | at the end | 478 | 570 |
| `openssl enc` | 3.0.13 | no | 1219 | 1111 |

## 2026-12-30 08:49 UTC, ryp 0.10.0, BASELINE v0.10.0 on enwik9

- Commit: [`ca160de81938e8b83317b3031544f006890c9748`](https://github.com/Aureuma/ryp/commit/ca160de81938e8b83317b3031544f006890c9748)
- Rust: rustc 1.101.0 (4fe83d837 2026-12-22)
- Libraries: libsodium 1.0.23, libsodium-sys-stable 1.25.0, prost 0.14.6
- Runner: ubuntu-24.04-arm, Neoverse-N2, 4 cores
- Run: https://github.com/Aureuma/ryp/actions/runs/52714605336, median of 11 rounds
- Check: none, this record is the baseline

| Metric | Median | v0.10.0 code, same run | Change, same run | Since BASELINE record | Since previous record |
|---|--:|--:|--:|--:|--:|
| Encrypt, 1 KiB files | 1249 files/s | n/a | n/a | -4.5 % | -2.3 % |
| Decrypt, 1 KiB files | 1287 files/s | n/a | n/a | -4.3 % | -1.7 % |
| Encrypt, 1 MiB files | 304 MB/s | n/a | n/a | n/a | n/a |
| Decrypt, 1 MiB files | 307 MB/s | n/a | n/a | n/a | n/a |
| Encrypt, enwik9 stream | 463 MB/s | n/a | n/a | n/a | n/a |
| Decrypt, enwik9 stream | 464 MB/s | n/a | n/a | n/a | n/a |
| Encrypt, enwik9 stream `--fast` | 3197 MB/s | n/a | n/a | n/a | n/a |
| Decrypt, enwik9 stream `--fast` | 3254 MB/s | n/a | n/a | n/a | n/a |
| Encrypt, 1 KiB stream, password | 7.3 runs/s | n/a | n/a | +6.7 % | +6.7 % |
| Decrypt, 1 KiB stream, password | 7.2 runs/s | n/a | n/a | +4.2 % | +7.4 % |
| Encrypt, 1 KiB files, public key | 1179 files/s | n/a | n/a | +0.6 % | +0.6 % |
| Decrypt, 1 KiB files, public key | 1222 files/s | n/a | n/a | +1.5 % | +1.8 % |
| Encrypt, 1 KiB files, 2 of 3 keys | 1252 files/s | n/a | n/a | -1.3 % | -0.8 % |
| Decrypt, 1 KiB files, 2 of 3 keys | 1293 files/s | n/a | n/a | -1.2 % | -0.6 % |

## 2026-12-30 09:01 UTC, ryp 0.10.1

- Commit: [`c3d271a790e166261b57b73116f8b46fa6baba98`](https://github.com/Aureuma/ryp/commit/c3d271a790e166261b57b73116f8b46fa6baba98)
- Rust: rustc 1.101.0 (4fe83d837 2026-12-22)
- Libraries: libsodium 1.0.23, libsodium-sys-stable 1.25.0, prost 0.14.6
- Runner: ubuntu-24.04-arm, Neoverse-N2, 4 cores
- Run: https://github.com/Aureuma/ryp/actions/runs/52715764092, median of 11 rounds
- Check: passed, no metric is more than 20 % below the v0.10.0 code

| Metric | Median | v0.10.0 code, same run | Change, same run | Since BASELINE record | Since previous record |
|---|--:|--:|--:|--:|--:|
| Encrypt, 1 KiB files | 1306 files/s | 1316 files/s | -0.8 % | +4.5 % | +4.5 % |
| Decrypt, 1 KiB files | 1345 files/s | 1341 files/s | +0.3 % | +4.5 % | +4.5 % |
| Encrypt, 1 MiB files | 307 MB/s | 308 MB/s | -0.2 % | +1.0 % | +1.0 % |
| Decrypt, 1 MiB files | 314 MB/s | 312 MB/s | +0.5 % | +2.2 % | +2.2 % |
| Encrypt, enwik9 stream | 465 MB/s | 465 MB/s | -0.0 % | +0.5 % | +0.5 % |
| Decrypt, enwik9 stream | 466 MB/s | 466 MB/s | -0.1 % | +0.4 % | +0.4 % |
| Encrypt, enwik9 stream `--fast` | 3202 MB/s | 3187 MB/s | +0.5 % | +0.2 % | +0.2 % |
| Decrypt, enwik9 stream `--fast` | 3292 MB/s | 3287 MB/s | +0.2 % | +1.2 % | +1.2 % |
| Encrypt, 1 KiB stream, password | 6.9 runs/s | 7.0 runs/s | -0.6 % | -5.0 % | -5.0 % |
| Decrypt, 1 KiB stream, password | 6.9 runs/s | 6.9 runs/s | +0.1 % | -3.7 % | -3.7 % |
| Encrypt, 1 KiB files, public key | 1218 files/s | 1210 files/s | +0.6 % | +3.3 % | +3.3 % |
| Decrypt, 1 KiB files, public key | 1243 files/s | 1245 files/s | -0.2 % | +1.7 % | +1.7 % |
| Encrypt, 1 KiB files, 2 of 3 keys | 1306 files/s | 1307 files/s | -0.1 % | +4.3 % | +4.3 % |
| Decrypt, 1 KiB files, 2 of 3 keys | 1347 files/s | 1342 files/s | +0.3 % | +4.2 % | +4.2 % |

## 2026-12-30 09:27 UTC, ryp 0.10.2

- Commit: [`08d9d2e1272fd11571c15fa29f55efaedfeb997d`](https://github.com/Aureuma/ryp/commit/08d9d2e1272fd11571c15fa29f55efaedfeb997d)
- Rust: rustc 1.101.0 (4fe83d837 2026-12-22)
- Libraries: libsodium 1.0.23, libsodium-sys-stable 1.25.0, prost 0.14.6
- Runner: ubuntu-24.04-arm, Neoverse-N2, 4 cores
- Run: https://github.com/Aureuma/ryp/actions/runs/52720208106, median of 11 rounds
- Check: passed, no metric is more than 20 % below the v0.10.0 code

| Metric | Median | v0.10.0 code, same run | Change, same run | Since BASELINE record | Since previous record |
|---|--:|--:|--:|--:|--:|
| Encrypt, 1 KiB files | 1291 files/s | 1314 files/s | -1.7 % | +3.4 % | -1.1 % |
| Decrypt, 1 KiB files | 1329 files/s | 1329 files/s | +0.0 % | +3.3 % | -1.2 % |
| Encrypt, 1 MiB files | 308 MB/s | 303 MB/s | +1.5 % | +1.2 % | +0.2 % |
| Decrypt, 1 MiB files | 313 MB/s | 309 MB/s | +1.3 % | +2.1 % | -0.2 % |
| Encrypt, enwik9 stream | 465 MB/s | 465 MB/s | -0.0 % | +0.5 % | +0.1 % |
| Decrypt, enwik9 stream | 466 MB/s | 466 MB/s | -0.0 % | +0.5 % | +0.0 % |
| Encrypt, enwik9 stream `--fast` | 3184 MB/s | 3176 MB/s | +0.2 % | -0.4 % | -0.6 % |
| Decrypt, enwik9 stream `--fast` | 3290 MB/s | 3286 MB/s | +0.1 % | +1.1 % | -0.1 % |
| Encrypt, 1 KiB stream, password | 7.0 runs/s | 7.0 runs/s | -0.2 % | -4.7 % | +0.8 % |
| Decrypt, 1 KiB stream, password | 6.9 runs/s | 6.9 runs/s | -0.1 % | -3.5 % | +0.6 % |
| Encrypt, 1 KiB files, public key | 1211 files/s | 1201 files/s | +0.8 % | +2.7 % | -0.6 % |
| Decrypt, 1 KiB files, public key | 1246 files/s | 1241 files/s | +0.3 % | +1.9 % | +0.2 % |
| Encrypt, 1 KiB files, 2 of 3 keys | 1313 files/s | 1309 files/s | +0.3 % | +4.8 % | +0.5 % |
| Decrypt, 1 KiB files, 2 of 3 keys | 1338 files/s | 1340 files/s | -0.1 % | +3.5 % | -0.7 % |

## 2027-01-01 00:11 UTC, ryp 0.10.29

- Commit: [`112d0d8d4279e39bd893b3f75ece01efb04e2096`](https://github.com/Aureuma/ryp/commit/112d0d8d4279e39bd893b3f75ece01efb04e2096)
- Rust: rustc 1.101.0 (4fe83d837 2026-12-22)
- Libraries: libsodium 1.0.23, libsodium-sys-stable 1.25.0, prost 0.14.6
- Runner: ubuntu-24.04-arm, Neoverse-V3, 4 cores
- Run: https://github.com/Aureuma/ryp/actions/runs/53059746511, median of 11 rounds
- Check: passed, no metric is more than 20 % below the v0.10.0 code

| Metric | Median | v0.10.0 code, same run | Change, same run | Since BASELINE record | Since previous record |
|---|--:|--:|--:|--:|--:|
| Encrypt, 1 KiB files | 2534 files/s | 2320 files/s | +9.2 % | n/a | n/a |
| Decrypt, 1 KiB files | 3356 files/s | 2386 files/s | +40.7 % | n/a | n/a |
| Encrypt, 1 MiB files | 358 MB/s | 376 MB/s | -4.8 % | n/a | n/a |
| Decrypt, 1 MiB files | 362 MB/s | 378 MB/s | -4.2 % | n/a | n/a |
| Encrypt, enwik9 stream | 537 MB/s | 537 MB/s | -0.1 % | n/a | n/a |
| Decrypt, enwik9 stream | 537 MB/s | 537 MB/s | -0.1 % | n/a | n/a |
| Encrypt, enwik9 stream `--fast` | 3186 MB/s | 3183 MB/s | +0.1 % | n/a | n/a |
| Decrypt, enwik9 stream `--fast` | 3283 MB/s | 3285 MB/s | -0.0 % | n/a | n/a |
| Encrypt, 1 KiB stream, password | 8.2 runs/s | 8.2 runs/s | +0.4 % | n/a | n/a |
| Decrypt, 1 KiB stream, password | 8.3 runs/s | 8.2 runs/s | +0.9 % | n/a | n/a |
| Encrypt, 1 KiB files, public key | 2204 files/s | 2050 files/s | +7.5 % | n/a | n/a |
| Decrypt, 1 KiB files, public key | 2808 files/s | 2109 files/s | +33.1 % | n/a | n/a |
| Encrypt, 1 KiB files, 2 of 3 keys | 2451 files/s | 2257 files/s | +8.6 % | n/a | n/a |
| Decrypt, 1 KiB files, 2 of 3 keys | 3236 files/s | 2346 files/s | +37.9 % | n/a | n/a |

## 2027-01-01 00:22 UTC, ryp 0.11.0

- Commit: [`b1141abe40de3a0abffe33ebc4930dca57d51205`](https://github.com/Aureuma/ryp/commit/b1141abe40de3a0abffe33ebc4930dca57d51205)
- Rust: rustc 1.101.0 (4fe83d837 2026-12-22)
- Libraries: libsodium 1.0.23, libsodium-sys-stable 1.25.0, prost 0.14.6
- Runner: ubuntu-24.04-arm, Neoverse-V3, 4 cores
- Run: https://github.com/Aureuma/ryp/actions/runs/53061061965, median of 11 rounds
- Check: passed, no metric is more than 20 % below the v0.10.0 code

| Metric | Median | v0.10.0 code, same run | Change, same run | Since BASELINE record | Since previous record |
|---|--:|--:|--:|--:|--:|
| Encrypt, 1 KiB files | 2384 files/s | 2220 files/s | +7.4 % | n/a | -5.9 % |
| Decrypt, 1 KiB files | 3141 files/s | 2318 files/s | +35.5 % | n/a | -6.4 % |
| Encrypt, 1 MiB files | 351 MB/s | 367 MB/s | -4.3 % | n/a | -2.0 % |
| Decrypt, 1 MiB files | 353 MB/s | 369 MB/s | -4.4 % | n/a | -2.6 % |
| Encrypt, enwik9 stream | 536 MB/s | 537 MB/s | -0.2 % | n/a | -0.1 % |
| Decrypt, enwik9 stream | 536 MB/s | 537 MB/s | -0.2 % | n/a | -0.1 % |
| Encrypt, enwik9 stream `--fast` | 3138 MB/s | 3158 MB/s | -0.7 % | n/a | -1.5 % |
| Decrypt, enwik9 stream `--fast` | 3285 MB/s | 3284 MB/s | +0.0 % | n/a | +0.1 % |
| Encrypt, 1 KiB stream, password | 7.9 runs/s | 7.9 runs/s | -0.4 % | n/a | -3.7 % |
| Decrypt, 1 KiB stream, password | 7.9 runs/s | 7.9 runs/s | +0.2 % | n/a | -4.7 % |
| Encrypt, 1 KiB files, public key | 2103 files/s | 1995 files/s | +5.5 % | n/a | -4.6 % |
| Decrypt, 1 KiB files, public key | 2645 files/s | 2054 files/s | +28.8 % | n/a | -5.8 % |
| Encrypt, 1 KiB files, 2 of 3 keys | 2346 files/s | 2216 files/s | +5.9 % | n/a | -4.3 % |
| Decrypt, 1 KiB files, 2 of 3 keys | 3064 files/s | 2287 files/s | +34.0 % | n/a | -5.3 % |

## 2027-01-01 00:37 UTC, ryp 0.11.0

- Commit: [`2c28bcfeeb75d4c00652b52774a3865989e00ddc`](https://github.com/Aureuma/ryp/commit/2c28bcfeeb75d4c00652b52774a3865989e00ddc)
- Rust: rustc 1.101.0 (4fe83d837 2026-12-22)
- Libraries: libsodium 1.0.23, libsodium-sys-stable 1.25.0, prost 0.14.6
- Runner: ubuntu-24.04-arm, Neoverse-N2, 4 cores
- Run: https://github.com/Aureuma/ryp/actions/runs/53061658917, median of 11 rounds
- Check: passed, no metric is more than 20 % below the v0.10.0 code

| Metric | Median | v0.10.0 code, same run | Change, same run | Since BASELINE record | Since previous record |
|---|--:|--:|--:|--:|--:|
| Encrypt, 1 KiB files | 1604 files/s | 1312 files/s | +22.2 % | +28.4 % | n/a |
| Decrypt, 1 KiB files | 1906 files/s | 1353 files/s | +40.9 % | +48.1 % | n/a |
| Encrypt, 1 MiB files | 290 MB/s | 308 MB/s | -5.8 % | -4.7 % | n/a |
| Decrypt, 1 MiB files | 294 MB/s | 312 MB/s | -5.7 % | -4.1 % | n/a |
| Encrypt, enwik9 stream | 466 MB/s | 466 MB/s | -0.0 % | +0.6 % | n/a |
| Decrypt, enwik9 stream | 466 MB/s | 466 MB/s | -0.0 % | +0.5 % | n/a |
| Encrypt, enwik9 stream `--fast` | 3211 MB/s | 3208 MB/s | +0.1 % | +0.4 % | n/a |
| Decrypt, enwik9 stream `--fast` | 3300 MB/s | 3294 MB/s | +0.2 % | +1.4 % | n/a |
| Encrypt, 1 KiB stream, password | 7.1 runs/s | 7.1 runs/s | -0.7 % | -2.9 % | n/a |
| Decrypt, 1 KiB stream, password | 7.1 runs/s | 7.1 runs/s | +0.8 % | -0.9 % | n/a |
| Encrypt, 1 KiB files, public key | 1458 files/s | 1207 files/s | +20.8 % | +23.6 % | n/a |
| Decrypt, 1 KiB files, public key | 1705 files/s | 1243 files/s | +37.1 % | +39.5 % | n/a |
| Encrypt, 1 KiB files, 2 of 3 keys | 1606 files/s | 1320 files/s | +21.7 % | +28.3 % | n/a |
| Decrypt, 1 KiB files, 2 of 3 keys | 1920 files/s | 1346 files/s | +42.6 % | +48.5 % | n/a |

## 2027-01-01 00:46 UTC, ryp 0.11.0

- Commit: [`b1141abe40de3a0abffe33ebc4930dca57d51205`](https://github.com/Aureuma/ryp/commit/b1141abe40de3a0abffe33ebc4930dca57d51205)
- Rust: rustc 1.101.0 (4fe83d837 2026-12-22)
- Libraries: libsodium 1.0.23, libsodium-sys-stable 1.25.0, prost 0.14.6
- Runner: ubuntu-24.04-arm, Neoverse-N2, 4 cores
- Run: https://github.com/Aureuma/ryp/actions/runs/53063379827, median of 11 rounds
- Check: passed, no metric is more than 20 % below the v0.10.0 code

| Metric | Median | v0.10.0 code, same run | Change, same run | Since BASELINE record | Since previous record |
|---|--:|--:|--:|--:|--:|
| Encrypt, 1 KiB files | 1617 files/s | 1340 files/s | +20.7 % | +29.4 % | +0.8 % |
| Decrypt, 1 KiB files | 1949 files/s | 1362 files/s | +43.1 % | +51.5 % | +2.3 % |
| Encrypt, 1 MiB files | 292 MB/s | 311 MB/s | -6.1 % | -4.0 % | +0.6 % |
| Decrypt, 1 MiB files | 294 MB/s | 315 MB/s | -6.5 % | -4.2 % | +0.0 % |
| Encrypt, enwik9 stream | 465 MB/s | 465 MB/s | -0.0 % | +0.5 % | -0.2 % |
| Decrypt, enwik9 stream | 466 MB/s | 466 MB/s | -0.0 % | +0.4 % | -0.0 % |
| Encrypt, enwik9 stream `--fast` | 3217 MB/s | 3207 MB/s | +0.3 % | +0.6 % | +0.2 % |
| Decrypt, enwik9 stream `--fast` | 3294 MB/s | 3287 MB/s | +0.2 % | +1.2 % | -0.2 % |
| Encrypt, 1 KiB stream, password | 7.1 runs/s | 7.0 runs/s | +0.5 % | -3.3 % | -0.6 % |
| Decrypt, 1 KiB stream, password | 7.0 runs/s | 7.0 runs/s | +0.1 % | -2.8 % | -1.4 % |
| Encrypt, 1 KiB files, public key | 1367 files/s | 1158 files/s | +18.1 % | +16.0 % | -6.2 % |
| Decrypt, 1 KiB files, public key | 1573 files/s | 1195 files/s | +31.5 % | +28.7 % | -7.8 % |
| Encrypt, 1 KiB files, 2 of 3 keys | 1553 files/s | 1301 files/s | +19.3 % | +24.0 % | -3.3 % |
| Decrypt, 1 KiB files, 2 of 3 keys | 1853 files/s | 1342 files/s | +38.0 % | +43.3 % | -3.5 % |

## 2027-01-01 04:31 UTC, ryp 0.11.3

- Commit: [`e4b492402276565609002937c268a7a6e5ccdd81`](https://github.com/Aureuma/ryp/commit/e4b492402276565609002937c268a7a6e5ccdd81)
- Rust: rustc 1.101.0 (4fe83d837 2026-12-22)
- Libraries: libsodium 1.0.23, libsodium-sys-stable 1.25.0, prost 0.14.6
- Runner: ubuntu-24.04-arm, Neoverse-V3, 4 cores
- Run: https://github.com/Aureuma/ryp/actions/runs/53088404755, median of 11 rounds
- Check: passed, no metric is more than 20 % below the v0.10.0 code

| Metric | Median | v0.10.0 code, same run | Change, same run | Since BASELINE record | Since previous record |
|---|--:|--:|--:|--:|--:|
| Encrypt, 1 KiB files | 2579 files/s | 2258 files/s | +14.2 % | n/a | n/a |
| Decrypt, 1 KiB files | 3475 files/s | 2330 files/s | +49.1 % | n/a | n/a |
| Encrypt, 1 MiB files | 362 MB/s | 375 MB/s | -3.6 % | n/a | n/a |
| Decrypt, 1 MiB files | 365 MB/s | 380 MB/s | -3.9 % | n/a | n/a |
| Encrypt, enwik9 stream | 536 MB/s | 537 MB/s | -0.2 % | n/a | n/a |
| Decrypt, enwik9 stream | 536 MB/s | 536 MB/s | -0.1 % | n/a | n/a |
| Encrypt, enwik9 stream `--fast` | 3195 MB/s | 3194 MB/s | +0.0 % | n/a | n/a |
| Decrypt, enwik9 stream `--fast` | 3281 MB/s | 3281 MB/s | +0.0 % | n/a | n/a |
| Encrypt, 1 KiB stream, password | 9.0 runs/s | 9.0 runs/s | -0.1 % | n/a | n/a |
| Decrypt, 1 KiB stream, password | 8.9 runs/s | 8.9 runs/s | +0.1 % | n/a | n/a |
| Encrypt, 1 KiB files, public key | 2251 files/s | 1995 files/s | +12.8 % | n/a | n/a |
| Decrypt, 1 KiB files, public key | 2883 files/s | 2053 files/s | +40.4 % | n/a | n/a |
| Encrypt, 1 KiB files, 2 of 3 keys | 2539 files/s | 2212 files/s | +14.8 % | n/a | n/a |
| Decrypt, 1 KiB files, 2 of 3 keys | 3391 files/s | 2292 files/s | +47.9 % | n/a | n/a |

## 2027-01-01 10:54 UTC, ryp 0.11.4

- Commit: [`ba4bbebc787ad661a0811a6d557c46b2418a2356`](https://github.com/Aureuma/ryp/commit/ba4bbebc787ad661a0811a6d557c46b2418a2356)
- Rust: rustc 1.101.0 (4fe83d837 2026-12-22)
- Libraries: libsodium 1.0.23, libsodium-sys-stable 1.25.0, prost 0.14.6
- Runner: ubuntu-24.04-arm, Neoverse-N2, 4 cores
- Run: https://github.com/Aureuma/ryp/actions/runs/53127772766, median of 11 rounds
- Check: passed, no metric is more than 20 % below the v0.10.0 code

| Metric | Median | v0.10.0 code, same run | Change, same run | Since BASELINE record | Since previous record |
|---|--:|--:|--:|--:|--:|
| Encrypt, 1 KiB files | 1569 files/s | 1301 files/s | +20.6 % | +25.6 % | n/a |
| Decrypt, 1 KiB files | 1857 files/s | 1329 files/s | +39.7 % | +44.3 % | n/a |
| Encrypt, 1 MiB files | 286 MB/s | 305 MB/s | -6.2 % | -6.0 % | n/a |
| Decrypt, 1 MiB files | 291 MB/s | 309 MB/s | -5.7 % | -5.2 % | n/a |
| Encrypt, enwik9 stream | 465 MB/s | 465 MB/s | +0.0 % | +0.4 % | n/a |
| Decrypt, enwik9 stream | 466 MB/s | 466 MB/s | -0.0 % | +0.3 % | n/a |
| Encrypt, enwik9 stream `--fast` | 3181 MB/s | 3180 MB/s | +0.0 % | -0.5 % | n/a |
| Decrypt, enwik9 stream `--fast` | 3281 MB/s | 3280 MB/s | +0.0 % | +0.8 % | n/a |
| Encrypt, 1 KiB stream, password | 6.9 runs/s | 7.0 runs/s | -0.4 % | -5.2 % | n/a |
| Decrypt, 1 KiB stream, password | 7.0 runs/s | 6.9 runs/s | +1.5 % | -2.7 % | n/a |
| Encrypt, 1 KiB files, public key | 1405 files/s | 1190 files/s | +18.0 % | +19.1 % | n/a |
| Decrypt, 1 KiB files, public key | 1629 files/s | 1224 files/s | +33.0 % | +33.3 % | n/a |
| Encrypt, 1 KiB files, 2 of 3 keys | 1527 files/s | 1271 files/s | +20.2 % | +22.0 % | n/a |
| Decrypt, 1 KiB files, 2 of 3 keys | 1797 files/s | 1311 files/s | +37.1 % | +39.0 % | n/a |

## 2027-01-01 11:01 UTC, ryp 0.11.5

- Commit: [`67a0b5daacb61e1fc30ba0c8a181718d95d57105`](https://github.com/Aureuma/ryp/commit/67a0b5daacb61e1fc30ba0c8a181718d95d57105)
- Rust: rustc 1.101.0 (4fe83d837 2026-12-22)
- Libraries: libsodium 1.0.23, libsodium-sys-stable 1.25.0, prost 0.14.6
- Runner: ubuntu-24.04-arm, Neoverse-N2, 4 cores
- Run: https://github.com/Aureuma/ryp/actions/runs/53128542759, median of 11 rounds
- Check: passed, no metric is more than 20 % below the v0.10.0 code

| Metric | Median | v0.10.0 code, same run | Change, same run | Since BASELINE record | Since previous record |
|---|--:|--:|--:|--:|--:|
| Encrypt, 1 KiB files | 1643 files/s | 1318 files/s | +24.7 % | +31.6 % | +4.7 % |
| Decrypt, 1 KiB files | 1965 files/s | 1369 files/s | +43.5 % | +52.7 % | +5.8 % |
| Encrypt, 1 MiB files | 292 MB/s | 310 MB/s | -5.6 % | -3.8 % | +2.2 % |
| Decrypt, 1 MiB files | 297 MB/s | 316 MB/s | -5.9 % | -3.2 % | +2.2 % |
| Encrypt, enwik9 stream | 466 MB/s | 465 MB/s | +0.1 % | +0.6 % | +0.1 % |
| Decrypt, enwik9 stream | 466 MB/s | 466 MB/s | -0.0 % | +0.5 % | +0.0 % |
| Encrypt, enwik9 stream `--fast` | 3209 MB/s | 3207 MB/s | +0.0 % | +0.4 % | +0.9 % |
| Decrypt, enwik9 stream `--fast` | 3296 MB/s | 3288 MB/s | +0.2 % | +1.3 % | +0.5 % |
| Encrypt, 1 KiB stream, password | 7.3 runs/s | 7.4 runs/s | -1.2 % | -0.3 % | +5.4 % |
| Decrypt, 1 KiB stream, password | 7.3 runs/s | 7.3 runs/s | -0.8 % | +1.2 % | +4.1 % |
| Encrypt, 1 KiB files, public key | 1468 files/s | 1211 files/s | +21.2 % | +24.6 % | +4.5 % |
| Decrypt, 1 KiB files, public key | 1704 files/s | 1250 files/s | +36.3 % | +39.5 % | +4.6 % |
| Encrypt, 1 KiB files, 2 of 3 keys | 1575 files/s | 1300 files/s | +21.2 % | +25.8 % | +3.1 % |
| Decrypt, 1 KiB files, 2 of 3 keys | 1877 files/s | 1333 files/s | +40.9 % | +45.2 % | +4.5 % |
