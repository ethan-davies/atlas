# Format specification v1

This is the published 1.0 format specification. Object format, on-disk layout, index schema, and wire protocol described here are frozen at version 1. Readers must accept version 1. Writers must emit version 1. A newer version is refused.

Objects are encoded as RFC 8949 §4.2.1 deterministic CBOR maps with unsigned integer keys. Decoding rejects trailing bytes, non-canonical encodings, unknown keys, and unknown versions.

Byte strings carry identifiers, salts, nonces, signatures, and ciphertext. Integers use preferred encoding. Optional fields are omitted when absent.

## Identifiers

| Name | Length |
| --- | --- |
| Change ID, scope ID, file ID | 16 bytes |
| Commit ID, principal ID, blob ID, commitment | 32 bytes |

Principal ID is `BLAKE3("atlas/principal/v1" || ed25519_public_key)`.

Blob ID is `BLAKE3("atlas/blob/v1" || blob_key || bytes)`, where `blob_key` is derived from the scope epoch key.

Tree ID is `BLAKE3("atlas/tree/v1" || canonical(sorted TreeEntry list))`.

An empty policy ref is `BLAKE3("atlas/policy/v1" || empty)`.

## Hashing

`hash(domain, data) = BLAKE3(domain || data)`

Layer commitment:

1. Encode `LayerPlain` without the salt field.
2. `inner = BLAKE3("atlas/layer-plain/v1" || body)`
3. `commitment = BLAKE3("atlas/layer-commit/v1" || salt || inner)`

Commit ID:

`BLAKE3("atlas/commit/v1" || canonical(Commit without signature))`

Commit layers are sorted by scope ID.

## Paths

Repository paths use `/`, are relative, and reject empty, `.`, `..`, `.atlas`, and `.git` components. Components also reject trailing dots or spaces, ASCII control bytes, `<>:"|?*`, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `CLOCK$`, `COM1`–`COM9`, `LPT1`–`LPT9`), including those names with an extension.

## Common keys

Every object starts with key `0` as `version = 1`.

### Op

| Key | Field |
| --- | --- |
| 0 | kind: 1 put, 2 delete, 3 rename, 4 set mode |
| 1 | path |
| 2 | file ID |
| 3 | blob refs |
| 4 | mode |
| 5 | rename from |
| 6 | rename to |

### LayerPlain

| Key | Field |
| --- | --- |
| 0 | version |
| 1 | ops |
| 2 | deps |
| 3 | salt (32 bytes) |
| 4 | checkpoint |
| 5 | note |
| 6 | conflicts (omitted when empty) |

### Conflict

| Key | Field |
| --- | --- |
| 0 | path |
| 1 | file ID |
| 2 | base side |
| 3 | sides (`{0: blob refs, 1: mode, 2: scope ID}`) |
| 4 | hidden side (true when a side is withheld from this view) |

### LayerSealed

| Key | Field |
| --- | --- |
| 0 | version |
| 1 | scope ID |
| 2 | epoch |
| 3 | nonce (24 bytes) |
| 4 | ciphertext |

### Commit

| Key | Field |
| --- | --- |
| 0 | version |
| 1 | change ID |
| 2 | parents |
| 3 | layers (`{0: scope ID, 1: commitment}`) |
| 4 | policy ref |
| 5 | author |
| 6 | time (Unix seconds) |
| 7 | message |
| 8 | provenance (`{0: agent, 1: model, 2: session, 3: tool_calls_digest}`) |
| 9 | signature (64 bytes) |

### Scope

| Key | Field |
| --- | --- |
| 0 | version |
| 1 | ID |
| 2 | label |
| 3 | epochs (`{0: n, 1: envelopes}`) |

Envelope keys: `0` recipient kind (0 principal, 1 group), `1` recipient ID, `2` wrapped key.

### Ref

| Key | Field |
| --- | --- |
| 0 | version |
| 1 | name |
| 2 | target |
| 3 | visibility scope |
| 4 | write audience (`{0: scopes, 1: principals}`) |
| 5 | flags bitfield |

Flag bits: 1 fast-forward only, 2 require review, 4 protected, 8 immutable.

### PullRequest

| Key | Field |
| --- | --- |
| 0 | version |
| 1 | ID (16 bytes) |
| 2 | scope ID |
| 3 | epoch |
| 4 | author |
| 5 | time (Unix seconds) |
| 6 | status: 0 open, 1 merged, 2 closed |
| 7 | nonce (24 bytes) |
| 8 | ciphertext |
| 9 | signer |
| 10 | signature (64 bytes) |

The ciphertext is `PullRequestPlain` sealed under the pull request scope:

| Key | Field |
| --- | --- |
| 0 | version |
| 1 | source |
| 2 | source commit |
| 3 | target |
| 4 | title |
| 5 | description |
| 6 | publish on merge |
| 7 | merge commit (optional) |
| 8 | comments (optional) |

### PullRequestComment

| Key | Field |
| --- | --- |
| 0 | version |
| 1 | ID (16 bytes) |
| 2 | pull request ID |
| 3 | scope ID |
| 4 | epoch |
| 5 | author |
| 6 | time (Unix seconds) |
| 7 | kind: 0 comment, 1 approve, 2 request changes |
| 8 | nonce (24 bytes) |
| 9 | ciphertext |
| 10 | signature (64 bytes) |

The ciphertext is `CommentPlain` sealed under the comment scope, which may be narrower than the pull request scope.

Pull request digest is `BLAKE3("atlas/pr/v1" || canonical(PullRequest without signature))`. Comment digest is `BLAKE3("atlas/pr-comment/v1" || canonical(PullRequestComment without signature))`.

## Access log

The local access log is a sequence of frames: a 4-byte big-endian length followed by a canonical CBOR entry. Each entry is a map:

| Key | Field |
| --- | --- |
| 0 | version |
| 1 | seq |
| 2 | prev hash (32 bytes) |
| 3 | time (Unix seconds) |
| 4 | author |
| 5 | body |
| 6 | signature (64 bytes) |

Body kinds 0–12 are genesis through set-admins. Kind 9 is `schedule_publish` (`scope_id`, `time`, `publisher`). Kind 13 is `rescope_layer` (`commitment`, `from_scope`, `to_scope`, `blobs`). Kind 14 is `history_cut` (`scope_id`, `commit_id`, `mode`: 0 full, 1 from-here, 2 squash). Kind 15 is `add_group_member` (`name`, `member`). Kind 16 is `remove_group_member` (`name`, `member`).

A `publish` entry may be signed by an admin, or by the `publisher` named in a due `schedule_publish` for that scope.

`AddPrincipal` records must use `id = BLAKE3("atlas/principal/v1" || verifying_key)` and a wrapping key derived from that verifying key.

Group grants use recipient kind 1. The wrapped key is a concatenation of `principal_id || u16be length || envelope` for each current member.

Entry hash is `BLAKE3("atlas/access-entry/v1" || canonical(entry without signature))`. The signature is Ed25519 over that hash. `prev` of seq 0 is 32 zero bytes.

## Ref log

Each ref has a signed log of frames: a 4-byte big-endian length followed by a canonical CBOR entry.

| Key | Field |
| --- | --- |
| 0 | version |
| 1 | seq |
| 2 | prev hash (32 bytes) |
| 3 | name |
| 4 | old commit (optional) |
| 5 | new commit (optional) |
| 6 | signer |
| 7 | time (Unix seconds) |
| 8 | signature (64 bytes) |

Entry hash is `BLAKE3("atlas/ref-entry/v1" || canonical(entry without signature))`. The signature is Ed25519 over that hash. `prev` of seq 0 is 32 zero bytes.

## On-disk layout

A repository stores format version 1 in `.atlas/FORMAT` as a decimal integer followed by a newline. Missing `FORMAT` files are treated as version 1 and rewritten on open or `atlas migrate`.

```
.atlas/
  FORMAT            decimal disk format, currently 1
  store/            loose content-addressed objects
  index.sqlite      refs, ref logs, oplog, view caches, schema_version = 1
  keyring/          master.key and per-principal sealed signing keys
  access.log        local copy of the access log
  policy.toml       current policy source
  config.toml
  secrets.sealed    optional sealed secret catalog
```

Object files live at `store/{blobs,layers,commits,trees,prs,comments}/<id[0:2]>/<id[2:]>`. Writes go to a `.tmp` sibling and then replace the destination.

`index.sqlite` records `schema_version` in `meta`. Readers refuse a schema newer than 1.

Keyring files:

- `keyring/master.key`: 32 raw bytes
- `keyring/<principal-id>/signing.sealed`: 24-byte nonce followed by XChaCha20-Poly1305 ciphertext of the 32-byte Ed25519 secret, using a key derived from the master key with context `atlas/keyring/v1`

Capability tokens are canonical CBOR maps, version 1, signed over `atlas/capability/v1`.

## Server layout

`atlasd` data directories store `FORMAT` version 1 at the root, `server.key`, `repos/`, and `meta/` (sessions, audit log, webhooks, ETag key).

## Wire format

The public API is package `atlas.v1` in `crates/atlas-api/proto/atlas/v1/atlas.proto`. The frozen snapshot is `crates/atlas-api/schema/atlas.v1.proto`. HTTP/JSON uses `/v1/<rpc_name>`. The OpenAPI snapshot is `crates/atlas-api/schema/atlas.v1.openapi.json`. Wire format version is 1. Compatible changes within this version are additive.

## Remote layout

A dumb remote stores:

- `FORMAT` decimal disk format, currently 1 (missing files are accepted as version 1)
- `access.log`
- `policy/<policy_ref>`
- `store/{blobs,layers,commits,trees}/...`
- `refs/<name>`
- `reflogs/<name>`
- `secrets.sealed` when a secret catalog exists
- `store/prs/...` and `store/comments/...` for sealed pull requests and review comments

## Git mapping

The local index stores a bidirectional map of Git SHA and Atlas commit ID for imported history, plus per-view exported Git SHAs so repeated exports keep stable commit identities.

Golden vectors live in `crates/atlas-core/testdata/vectors/`.
