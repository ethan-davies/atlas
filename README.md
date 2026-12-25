# Atlas

Atlas is a distributed version control system written in Rust. Every change is sorted into scopes (named access groups), sealed per scope, and bound into a single shared commit identity. Each person sees only the parts of history they are allowed to open, and everyone still agrees on the same commit IDs.

---

## Why Atlas?

Git ties access to the repository: if you can read it, you can read all of it, including every old version. That one assumption causes most of the trouble. Secrets can't sit next to the code that uses them. A private file, branch or pull request can't live inside a shared project. A monorepo can't show each team only its own part. A security fix can't reach maintainers before it reaches the public. Going public means rewriting or abandoning the past, since history is permanent. Automated agents working in your checkout also inherit everything you can see.

Atlas treats these as one problem. Instead of attaching permissions to the repository, it attaches them to the content, and builds history on top of that.

## How it works

Paths are mapped to scopes by a versioned policy file. When you commit, Atlas splits the change into one layer per scope and encrypts each layer under that scope's key.

Each layer also gets a commitment: a salted hash of its contents. The commit ID is computed over these commitments rather than over the contents themselves. This is what lets different people share one history. Someone holding only the public layer can still recompute the commit ID and check the author's signature, because the hidden layers are present as opaque hashes. The random salts stop anyone from guessing a hidden file's contents and checking the guess against its hash.

A person's view of the repository is simply the history built from the layers they can open. Anything they cannot open is not part of their tree, so a public contributor sees a clean public history while a maintainer with more access sees the same commits with more in them.

The most important idea is that merging and publishing are separate. Merging puts a change into history. Publishing widens who can see it, by granting keys or moving a layer into a broader scope, and it never changes a commit ID. That is what makes an embargoed fix work: you can merge a security patch into a restricted scope, cut a release, send it to downstream maintainers, and only later publish it, with the commit IDs, tags and shipped release unchanged throughout.

## Beyond access control

Scopes apply to branches, tags and pull requests as well as files, so any of them can be restricted to an audience. A monorepo clone contains only the layers its user can read. Publishing can be scheduled, and a published path or scope carries either its full history, its current state only, or a squashed version. Deleting a scope destroys its keys, which removes the content permanently while the commit graph still verifies.

Secrets are a distinct object type. They are stored in a restricted scope and are not written to the tracked tree on checkout. `atlas run --secrets` injects them into a command's environment, and `atlas secrets render` writes a temporary file when one is needed.

Conflicts are stored as data, changes keep a stable ID across rewrites, and every command that changes the repository is recorded in an operation log that supports undo. Agents use scoped, time-limited capability tokens and lightweight parallel workspaces, and each change records which agent made it.

Atlas works without a server on local disk or other plain storage: a folder, an SSH host or an object store. It imports Git repositories and exports any view as a Git repository.

## Components

The `atlas` command is both the CLI and the library. It handles committing, verification, views, key management and remotes.

`atlasd` is the optional server. It enforces who can write, sends only the layers a caller can open, hides the existence of restricted refs, runs scheduled publishes, and stores pull requests. It is a thin binary over the `atlas-server` library, so it can also be embedded in another program.

The server exposes a versioned public API, and that API is the only way anything talks to it. The CLI uses the same API as everyone else. Atlas ships no web interface, but anyone can build a GitHub-style platform on the API without modifying the server. The specification covers delegated sessions, events and extension points for this.

## Trust model

With dumb storage, the store is trusted only for availability. It cannot read sealed layers, and any attempt to forge history or make an unauthorized ref update is detected by clients when they verify. With `atlasd`, the server is additionally trusted to enforce writes, hide restricted refs, and hold the keys for scopes you schedule for automatic publishing. It still cannot read other sealed scopes or forge signed commits.

Atlas cannot un-show data that someone has already seen. If a secret was ever visible to someone, rotate it. The specification's security section describes the full threat model.

## Building

```sh
cargo build --workspace
cargo test --workspace
```

## Contributing

Issues and pull requests are welcome. For anything beyond a small fix, please open an issue first so the approach can be discussed against the specification. Security-relevant changes, especially anything touching the crypto, canonical encoding or access log, need extra scrutiny and tests.

## License

Atlas is licensed under the Apache License, Version 2.0. See [`LICENSE`](LICENSE) for the full text.