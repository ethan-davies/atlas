# Atlas

Atlas is a distributed version control system with content-level access control.

This repository currently contains the object format, hashing, and cryptographic primitives used by later repository operations.

## Layout

- `crates/atlas-core` — identifiers, canonical encoding, objects, hashing
- `crates/atlas-crypto` — signing, sealing, key zeroization
- `crates/atlas-testkit` — fixtures and vector loading
- `docs/format.md` — frozen v1 object encoding
- `docs/libraries.md` — chosen libraries

## Test

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
