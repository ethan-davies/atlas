# Migration

Atlas 1.0 freezes disk format 1, object format 1, index schema 1, and wire format 1.

## Repositories

New repositories write `.atlas/FORMAT` containing `1`. Opening a repository with no `FORMAT` file treats it as version 1 and writes the marker. `atlas migrate` does the same and prints the resulting versions.

A `FORMAT` value greater than 1 is refused. Index schema versions greater than 1 are refused. Older markers are rewritten to 1.

## Remotes

The next successful push writes `FORMAT` on a dumb remote. Fetch accepts a missing remote `FORMAT` as version 1 and refuses a newer value.

## Server

`atlasd serve` writes `FORMAT` in the data directory. `atlasd migrate --data <dir>` writes the same marker without starting the server.

## Compatibility

Commit IDs, commitments, and signatures are unchanged by writing format markers. Clients that only understand version 1 continue to read migrated repositories.
