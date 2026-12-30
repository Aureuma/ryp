# Repository rules

- The version source is `version` in `Cargo.toml`. Every commit raises `PATCH`. See `RELEASE.md`.
- Files and streams must decrypt in both directions between ryp and each of rypt 0.8.0 and ryp 0.10.0.
  The `rypt` and `rych` byte strings in the source belong to the format and are not leftovers of the
  old name. See `INTERNALS.md`.
- From an encrypted directory, both old programs must return the exact record bytes. Restoring the
  directory needs ryp 0.11.0 or later. Never weaken a compatibility test to make it pass.
- Files in `tests/fixtures` came from the original program. Never regenerate them.
- Files in `tests/directory_vectors` define the directory format. Never change them. Add new ones.
- `benchmarks/HISTORY.md` only grows at the end. Only the `benchmark` workflow adds records, and its
  commits do not raise the version. The table in the README comes from a local run before a release,
  see `RELEASE.md`.
- This repository is Rust only. Tools and helpers are Rust too, in `benches` for the benchmark.
- Local checks: `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`,
  `cargo test --locked`.
