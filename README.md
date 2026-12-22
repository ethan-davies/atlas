# Atlas

Atlas is a distributed version control system with content-level access control.

This repository contains the object format, a local repository, and the `atlas` CLI.

## Layout

- `crates/atlas-core` — identifiers, canonical encoding, objects, hashing
- `crates/atlas-crypto` — signing, sealing, key zeroization
- `crates/atlas-store` — loose object store and SQLite index
- `crates/atlas-diff` — tree and text diffs
- `crates/atlas-repo` — working copy, commits, branches, operation log
- `crates/atlas-cli` — `atlas` command-line front end
- `crates/atlas-testkit` — fixtures and vector loading
- `docs/format.md` — frozen v1 object encoding
- `docs/libraries.md` — chosen libraries

## Local workflow

```
cargo run -p atlas-cli -- init
cargo run -p atlas-cli -- status
cargo run -p atlas-cli -- commit -m "message"
cargo run -p atlas-cli -- branch feature
cargo run -p atlas-cli -- checkout feature
cargo run -p atlas-cli -- log
cargo run -p atlas-cli -- diff
cargo run -p atlas-cli -- undo
```

## Test

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
