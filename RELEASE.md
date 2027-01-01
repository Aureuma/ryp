# Releasing ryp

The GitHub Release is the release. [`release.yml`](.github/workflows/release.yml) builds and
publishes it when a version tag arrives, if the tests and the benchmark pass. The
[Homebrew tap](https://github.com/Aureuma/homebrew-ryp) then follows by itself. ryp is not published on crates.io, and
`publish = false` in `Cargo.toml` keeps it that way until the owner decides otherwise.

## Version

- The only version source is `version` in `Cargo.toml`. `Cargo.lock` follows from any cargo
  command. `ryp --version`, the asset names and the tag check all derive from it.
- Every commit raises `PATCH`. A release raises `MINOR` and sets `PATCH` to 0.
- Only `vX.Y.0` is tagged, with an annotated tag. The exceptions are a fix for a broken release, see
  below, and a patch release that the owner asks for.
- Existing tags never move and are never reused. `v0.8.0` belongs to the original rypt.

## Assets

| Asset | Contents |
|---|---|
| `ryp_X.Y.0_darwin_arm64.tar.gz`, `ryp_X.Y.0_darwin_amd64.tar.gz` | macOS 11 or later |
| `ryp_X.Y.0_linux_arm64.tar.gz`, `ryp_X.Y.0_linux_amd64.tar.gz` | static binary (musl) |
| `ryp_X.Y.0_windows_amd64.tar.gz` | Windows |
| `checksums.txt` | SHA-256 of every archive |

Each archive has one folder with the binary, `LICENSE`, `THIRD-PARTY-NOTICES.md` and `README.md`. Before the
upload, the `build` job unpacks the archive, and encrypts, verifies and restores a small folder with its binary.

## Steps

1. Start from a clean, current `main` with a green `ci` run:

   ```sh
   git switch main && git pull --ff-only && git fetch --tags
   git status --porcelain
   git tag -l
   gh run list --workflow ci --branch main --limit 1
   ```

2. Set the next `X.Y.0` in `Cargo.toml` and run `cargo build` to update `Cargo.lock`. Add
   `## [vX.Y.0] - YYYY-MM-DD` (UTC) at the top of `CHANGELOG.md`, or replace `Unreleased` with the
   date if the entry is there already. The text of this entry becomes the release notes. If the
   linked libraries changed, update `THIRD-PARTY-NOTICES.md`.

3. Measure the release and the other tools on the maintainer's Mac. This updates the table in the README.
   It names a missing tool and how to install it. Close other programs first:

   ```sh
   cargo bench -p ryp-bench -- fetch
   cargo bench -p ryp-bench -- tools --readme
   ```

4. Check locally, then commit only this and push:

   ```sh
   cargo fmt --all -- --check
   cargo clippy --locked --workspace --all-targets -- -D warnings
   cargo test --locked --workspace
   git push origin main
   ```

5. Wait for `ci` and `benchmark` to pass on that commit. `benchmark` then adds its own commit to
   `main`. To try the packages first, rehearse. A rehearsal builds and tests every asset and checks
   the speed. It adds a benchmark record, but publishes no release:

   ```sh
   gh workflow run release --ref main
   ```

6. Tag the release commit, not the benchmark commit after it, and push the tag:

   ```sh
   git tag -a vX.Y.0 -m "ryp vX.Y.0" COMMIT
   git push origin vX.Y.0
   ```

7. When the `release` run is done, check the result:

   ```sh
   gh release view vX.Y.0
   gh release download vX.Y.0 --dir "$(mktemp -d)"
   shasum -a 256 -c checksums.txt
   ```

8. Start the update of the Homebrew formula:

   ```sh
   gh workflow run update-formula -R Aureuma/homebrew-ryp
   ```

   Then check it with `brew update && brew upgrade ryp`.

This workflow cannot start step 8 itself, because that needs a secret for the tap. Without step 8, the tap finds
the release by its own schedule. That is set to every hour, but GitHub often starts it only every 5 to 8 hours.
In return, there is no secret to create or to renew. After 60 days without activity in the tap, GitHub turns the
schedule off. The [README of the tap](https://github.com/Aureuma/homebrew-ryp#updates) says how to turn it on
again, and how to update the formula by hand if the workflow fails.

## Compatibility

Every release keeps this contract. The `compatibility` job of `ci` tests it with the released programs, and
the release needs that job.

| Encrypted by | Read by | Result |
|---|---|---|
| rypt 0.8.0, ryp 0.10.0 | this release | the original bytes |
| this release, a file or a stream | rypt 0.8.0, ryp 0.10.0 | the original bytes |
| this release, a directory | ryp 0.11.0 or later | the directory |
| this release, a directory | rypt 0.8.0, ryp 0.10.0 | the exact directory records, not a directory |

- `tests/fixtures` and `tests/directory_vectors` never change.
- If the job fails, stop the release. Never change the test to make it pass.
- Say in the release notes which version a reader needs when a release adds something that older versions
  cannot restore. [INTERNALS.md](INTERNALS.md#directories) has the format and
  [directory-recovery.md](docs/directory-recovery.md) the way back for users.

## Benchmark check

The `publish` job needs the `benchmark` job, so a slowdown stops the release before anything is public.

- The job builds the baseline code (`BASELINE_REF` in
  [`benchmark.yml`](.github/workflows/benchmark.yml)) and the release, and runs both in turns on the
  same machine. It fails if the median of any metric is more than 20 % below the baseline code.
- It does not judge by the stored numbers, because another machine can differ by more than 20 %
  without any change in the code. [HISTORY.md](benchmarks/HISTORY.md) shows both comparisons.
- After a failure, look at the record. If it looks like noise, rerun the failed jobs. If it is real, fix
  it on `main` and use the next version.
- To release a slowdown on purpose, run the workflow on the tag with a reason. The history keeps it:

  ```sh
  gh workflow run release --ref vX.Y.0 -f publish=true -f benchmark_override="REASON"
  ```

- After such a release, set `BASELINE_REF` to its tag. The next `benchmark` run on `main` measures it
  and marks a new BASELINE.

## When something goes wrong

- The `release` run fails before publishing: nothing is public. Rerun it if the cause was outside
  the code. Otherwise fix it on `main` and use the next version. Leave the tag.
- A published release is broken: do not delete it or replace its files. Fix `main`, release that
  commit as `vX.Y.1` by the same steps, and add "Superseded by vX.Y.1" to the notes of the broken
  one.
- Rollback for users: mark the last good release as the latest one, with
  `gh release edit vX.Y.0 --latest`, and then do step 8 of the release. A change of the formula by hand does not
  last, because the tap follows the latest release. Old releases stay available.
- A change to the file format is never part of a normal release. `ci` stops it when the
  compatibility job or the fixtures fail.
