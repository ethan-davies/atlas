# Threat model

This document records the reviewed threat model for Atlas 1.0. It maps the threats in the specification to mitigations that the implementation and tests enforce.

## Assets

- Scope epoch keys and principal signing keys
- Sealed layer plaintext and secret values
- Commit identity and history integrity
- Ref tips and access-log state
- Existence of restricted refs, scopes, and pull requests
- Capability tokens and delegated sessions

## Trust boundaries

| Boundary | Trusted for | Not trusted for |
| --- | --- | --- |
| Local client | Key use, view computation, signature checks | Honest remotes |
| Dumb storage | Availability | Confidentiality of sealed objects, honest ref updates |
| `atlasd` v1 | Write enforcement, existence hiding, scheduled-publish scopes it holds | Forging signed commits, reading scopes whose keys it does not hold |
| Platform backend | Acting within a delegated session | Widening the user's rights |

Revocation protects future data only. Anyone who already opened a layer keeps that plaintext.

## Threats and mitigations

| Threat | Mitigation | Evidence |
| --- | --- | --- |
| Guessing hidden content from hashes | Per-layer salt in commitments; scope-keyed blob IDs | `docs/format.md`, golden vectors, blob ID tests |
| Learning that a scope changed | Scope IDs remain visible; decoy layers are an operator choice | Format notes in `docs/format.md` |
| Malicious store rolling back or forking refs | Signed ref logs and client-remembered sequence numbers | Remote fetch verification |
| Unauthorized ref update | Server enforcement; clients verify the signer against the access log | Server push tests |
| Compromised admin key | Quorum for admin changes; append-only signed access log | Access-log verification |
| Departed collaborator with old keys | New epoch for future layers; rotate any secret that was visible | Scope rotate and revoke |
| Agent exfiltrating secrets | Capability tokens; secrets stay out of the tracked tree | Token and secrets tests |
| Server reading scheduled-publish scopes | Documented trust for those scopes until publish | README and schedule publish |
| Size and timing side channels | Denied fetches return uniform not-found | Conformance suite |
| Cross-scope inconsistency | Dependency rule at commit and fetch | Taint checks |
| Forged objects or non-canonical encodings | Canonical CBOR, version checks, commit signatures | Decode tests, fuzz targets, `atlas verify` |
| Local key theft | Keyring sealed at rest; key files restricted to the current user | Keyring layout, permission helpers |
| Format confusion after upgrade | Frozen v1 markers on disk, remotes, and the server | `FORMAT` checks and migrate |

## Fail-closed rules

Unclassified paths, undecryptable layers, unverifiable log entries, unsupported format versions, and case-colliding trees on case-insensitive filesystems are errors. They are never ignored.

## Residual risk

- A holder of a scope key can read every layer sealed under that epoch.
- Offline copies of old keys remain usable until the underlying secrets are rotated.
- `atlasd` must hold keys for scopes with a scheduled publish until that publish runs.
- Dumb storage cannot hide that a ref exists.
- Traffic analysis and object sizes can still leak coarse metadata.
- An independent external review is still appropriate before a hosted production deployment; this document is the in-repo review of the 1.0 design and implementation.

## Review checklist

1. Commit IDs stay identical across views and after publish.
2. A viewer who cannot open a layer cannot recover its plaintext from stored objects.
3. Access-log or ref-log tampering and rollback are detected on dumb remotes and `atlasd` fetches.
4. Denied server requests do not distinguish missing from forbidden.
5. Capability tokens cannot exceed the delegator's scopes, refs, or operations.
6. Secret values are not written to the tracked tree by checkout.
7. Unsupported object, disk, index, or wire versions are refused.
