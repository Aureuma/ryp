# Repository rules

- The version source is `version` in `Cargo.toml`. Every commit raises `PATCH`. See `RELEASE.md`.
- Files made by rypt 0.8.0 must keep decrypting, and rypt 0.8.0 must decrypt files made by ryp. The
  `rypt` and `rych` byte strings in the source belong to the format and are not leftovers of the
  old name. See `INTERNALS.md`.
- Files in `tests/fixtures` came from the original program. Never regenerate them.
- `benchmarks/HISTORY.md` only grows at the end. Only the `benchmark` workflow adds records, and its
  commits do not raise the version. The table in the README comes from a local run before a release,
  see `RELEASE.md`.
- This repository is Rust only. Tools and helpers are Rust too, in `benches` for the benchmark.
- Local checks: `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`,
  `cargo test --locked`.
