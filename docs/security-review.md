# Security review notes

These notes record the 1.0 implementation review against `docs/threat-model.md`.

## What was checked

- Canonical decode rejects trailing bytes, unknown keys, and unknown versions.
- Commit verification recomputes openable commitments, the commit ID, and the author signature.
- Access-log and ref-log chains fail closed on a broken hash, sequence, or signature.
- Server denials use not-found for missing and unauthorized resources.
- Capability tokens are versioned, signed, and expiry-checked.
- Secret rendering writes an ignored file and restricts its permissions.
- Key files are sealed or stored as raw secrets and then restricted to the current user on Unix and Windows.
- Fetch refuses a rolled-back access log from `atlasd`, and a layer that the caller can open must decrypt cleanly.

## Findings addressed for 1.0

- Object and remote replacements now succeed when the destination already exists on Windows.
- Working copies on platforms without Unix modes keep the recorded executable bit instead of rewriting files as non-executable.
- Case-insensitive filesystems reject trees that differ only by case.
- Path validation rejects names that Windows cannot store faithfully.
- Repositories, remotes, and server data directories record a frozen format version and refuse a newer one.

## Residual items

- Scope-ID blinding is not part of 1.0.
- Time-lock publish without a trusted server is not part of 1.0.
- Packed object storage is not part of the frozen v1 disk layout; objects remain loose.
- Hosted operators should still commission an independent review before production use.
