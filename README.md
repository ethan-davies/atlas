# Atlas

Atlas is a distributed version control system with content-level access control.

This repository contains the object format, a local repository, dumb-storage remotes, the `atlas` CLI, the `atlasd` server, the public API schema, client SDKs, and a reference platform backend.

## Layout

- `crates/atlas-core` — identifiers, canonical encoding, objects, hashing
- `crates/atlas-crypto` — signing, sealing, key wrapping, key zeroization
- `crates/atlas-policy` — policy parsing, path classification, guard rules
- `crates/atlas-accesslog` — access log entries, verification, state replay
- `crates/atlas-store` — loose object store and SQLite index
- `crates/atlas-diff` — tree diffs, text diffs, and three-way merge
- `crates/atlas-remote` — folder, SSH, and object-store remotes
- `crates/atlas-git` — Git import and deterministic view export
- `crates/atlas-api` — versioned public API schema, OpenAPI document, and generated clients
- `crates/atlas-proto` — wire protocol client
- `crates/atlas-server` — embeddable server library
- `crates/atlasd` — `atlasd` server binary
- `crates/atlas-sdk` — Rust client SDK and API conformance suite
- `crates/atlas-platform` — reference platform backend
- `crates/atlas-bench` — reproducible monorepo benchmarks
- `clients/typescript` — generated TypeScript client
- `clients/python` — generated Python client
- `crates/atlas-repo` — working copy, scopes, views, commits, merge, rebase, blame, publish, secrets, remotes, pull requests, workspaces, capability tokens, and operation log
- `crates/atlas-cli` — `atlas` command-line front end
- `crates/atlas-testkit` — fixtures and vector loading
- `docs/format.md` — frozen v1 format specification
- `docs/threat-model.md` — reviewed threat model
- `docs/cli.md` — command-line reference
- `docs/migration.md` — format migration
- `docs/platforms.md` — Linux, macOS, and Windows notes
- `docs/benchmarks.md` — reproducible benchmarks and fuzz campaigns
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
cargo run -p atlas-cli -- migrate
cargo run -p atlas-cli -- scope publish embargo-CVE --cut full
cargo run -p atlas-cli -- secrets set prod/db_url postgres://local
cargo run -p atlas-cli -- run --secrets prod -- printenv DB_URL
cargo run -p atlas-cli -- git import ../some-git-repo
cargo run -p atlas-cli -- git export --view public ../exported-git
cargo run -p atlasd -- serve --data ./atlasd-data --listen 127.0.0.1:7420
cargo run -p atlasd -- serve --data ./atlasd-data --tls-cert ./cert.pem --tls-key ./key.pem
cargo run -p atlasd -- admin --data ./atlasd-data principal
cargo run -p atlasd -- migrate --data ./atlasd-data
cargo run -p atlas-cli -- remote add origin atlas://127.0.0.1:7420/demo
cargo run -p atlas-cli -- scope schedule embargo-CVE --at 1893456000 --publisher <server-principal>
cargo run -p atlas-cli -- token create --scopes public --write --session agent-1 --refs 'agent/*'
cargo run -p atlas-cli -- workspace add agent --sparse src --bind-token <token>
cargo run -p atlas-cli -- --json --capability <token> --agent coder --model atlas status
cargo run -p atlas-cli -- pr create --source feature --target main --title "fix" --scope pr-private --publish-on-merge
cargo run -p atlas-cli -- pr review <id> --approve -m "lgtm"
cargo run -p atlas-cli -- pr merge <id>
cargo run -p atlasd -- backup --data ./atlasd-data --out ./atlasd-backup
cargo run -p atlas-platform
cargo run -p atlas-bench --release -- --files 400 --commits 4 --scopes 3 --seed 1
```

The server is trusted with keys for scopes that have a scheduled publish until that publish runs.

## Test

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
