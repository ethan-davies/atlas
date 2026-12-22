# Atlas

Atlas is a distributed version control system with content-level access control.

This repository contains the object format, a local repository, dumb-storage remotes, and the `atlas` CLI.

## Layout

- `crates/atlas-core` — identifiers, canonical encoding, objects, hashing
- `crates/atlas-crypto` — signing, sealing, key wrapping, key zeroization
- `crates/atlas-policy` — policy parsing, path classification, guard rules
- `crates/atlas-accesslog` — access log entries, verification, state replay
- `crates/atlas-store` — loose object store and SQLite index
- `crates/atlas-diff` — tree diffs, text diffs, and three-way merge
- `crates/atlas-remote` — folder, SSH, and object-store remotes
- `crates/atlas-git` — Git import and deterministic view export
- `crates/atlas-repo` — working copy, scopes, views, commits, merge, rebase, blame, publish, secrets, remotes, and operation log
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
cargo run -p atlas-cli -- mv README.md docs/README.md
cargo run -p atlas-cli -- merge feature
cargo run -p atlas-cli -- rebase main
cargo run -p atlas-cli -- blame README.md
cargo run -p atlas-cli -- bisect start
cargo run -p atlas-cli -- undo
cargo run -p atlas-cli -- scope list
cargo run -p atlas-cli -- policy explain README.md
cargo run -p atlas-cli -- principal add
cargo run -p atlas-cli -- principal export
cargo run -p atlas-cli -- principal add --key "ssh-ed25519 AAAA..."
cargo run -p atlas-cli -- group create readers
cargo run -p atlas-cli -- remote add origin ../atlas-remote
cargo run -p atlas-cli -- push
cargo run -p atlas-cli -- clone ../atlas-remote ../atlas-clone
cargo run -p atlas-cli -- fetch
cargo run -p atlas-cli -- verify --deep
cargo run -p atlas-cli -- scope publish embargo-CVE --cut full
cargo run -p atlas-cli -- secrets set prod/db_url postgres://local
cargo run -p atlas-cli -- run --secrets prod -- printenv DB_URL
cargo run -p atlas-cli -- git import ../some-git-repo
cargo run -p atlas-cli -- git export --view public ../exported-git
```

## Test

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
