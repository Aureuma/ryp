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
