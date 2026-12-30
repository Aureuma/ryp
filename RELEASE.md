# Releasing RYP

The GitHub Release is the release. [`release.yml`](.github/workflows/release.yml) builds and
publishes it when a version tag arrives. Homebrew then follows from the
[tap](https://github.com/SHi-ON/homebrew-terrabillion). RYP is not published on crates.io, and
`publish = false` in `Cargo.toml` keeps it that way until the owner decides otherwise.

## Version

- The only version source is `version` in `Cargo.toml`. `Cargo.lock` follows from any cargo
  command. `ryp --version`, the asset names and the tag check all derive from it.
- Every commit raises `PATCH`. A release raises `MINOR` and sets `PATCH` to 0.
- Only `vX.Y.0` is tagged, with an annotated tag. The exception is a fix for a broken release, see
  below.
- Existing tags never move and are never reused. `v0.8.0` belongs to the original rypt.

## Assets

| Asset | Contents |
|---|---|
| `ryp_X.Y.0_darwin_arm64.tar.gz`, `ryp_X.Y.0_darwin_amd64.tar.gz` | macOS 11 or later |
| `ryp_X.Y.0_linux_arm64.tar.gz`, `ryp_X.Y.0_linux_amd64.tar.gz` | static binary (musl) |
| `ryp_X.Y.0_windows_amd64.tar.gz` | Windows |
| `checksums.txt` | SHA-256 of every archive |

Each archive has one folder with the binary, `LICENSE`, `THIRD-PARTY-NOTICES.md` and `README.md`.

## Steps

1. Start from a clean, current `main` with a green `ci` run:

   ```sh
   git switch main && git pull --ff-only && git fetch --tags
   git status --porcelain
   git tag -l
   gh run list --workflow ci --branch main --limit 1
   ```

2. Set the next `X.Y.0` in `Cargo.toml` and run `cargo build` to update `Cargo.lock`. Add
   `## [vX.Y.0] - YYYY-MM-DD` (UTC) at the top of `CHANGELOG.md`. The text of this entry becomes
   the release notes. If the linked libraries changed, update `THIRD-PARTY-NOTICES.md`.

3. Check locally, then commit only this and push:

   ```sh
   cargo fmt --all -- --check
   cargo clippy --locked --all-targets -- -D warnings
   cargo test --locked
   git push origin main
   ```

4. Wait for `ci` to pass on that commit. To try the packages first, rehearse. A rehearsal builds
   and tests every asset and publishes nothing:

   ```sh
   gh workflow run release --ref main
   ```

5. Tag that commit and push the tag:

   ```sh
   git tag -a vX.Y.0 -m "RYP vX.Y.0"
   git push origin vX.Y.0
   ```

6. When the `release` run is done, check the result:

   ```sh
   gh release view vX.Y.0
   gh release download vX.Y.0 --dir "$(mktemp -d)"
   shasum -a 256 -c checksums.txt
   ```

7. Update the formula in the tap by its README, and check `brew upgrade ryp`.

## When something goes wrong

- The `release` run fails before publishing: nothing is public. Rerun it if the cause was outside
  the code. Otherwise fix it on `main` and use the next version. Leave the tag.
- A published release is broken: do not delete it or replace its files. Fix `main`, release that
  commit as `vX.Y.1` by the same steps, and add "Superseded by vX.Y.1" to the notes of the broken
  one.
- Rollback for users: point the formula in the tap back to the last good version, or download the
  older asset. Old releases stay available.
- A change to the file format is never part of a normal release. `ci` stops it when the
  compatibility job or the fixtures fail.
