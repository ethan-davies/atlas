# Library decisions

These choices are frozen for the current object format and planned storage and transport work.

## Encoding and hashing

- Canonical encoding: `cbor2`, RFC 8949 §4.2.1 deterministic CBOR. `minicbor` and `ciborium` do not emit that form.
- Hash: `blake3`, 256-bit, with a domain prefix.

## Cryptography

- Signatures: `ed25519-dalek`
- AEAD: `chacha20poly1305` using XChaCha20-Poly1305
- Key wrapping: `hpke` with X25519, not `age`
- Secret wiping: `zeroize`

## Storage

- Local metadata: `rusqlite` with the `bundled` feature
- Object remotes: `object_store` for local filesystem and S3-compatible buckets
- SSH remotes: a separate backend, not `object_store`

## Transport

- Async runtime: `tokio`
- Server API: `tonic` and `prost` over HTTP/2, with an HTTP/JSON gateway beside the same schema
- `quinn` is not the v1 API transport

## Other crates

- Diff: `imara-diff`
- Ignore rules: `ignore`
- Policy globs: `globset`
- CLI: `clap`
- Git import: `gix`
- Property tests: `proptest`
- Fuzzing: `cargo-fuzz`
