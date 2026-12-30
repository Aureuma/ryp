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
