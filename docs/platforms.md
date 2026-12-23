# Platforms

Atlas supports Linux, macOS, and Windows.

## Paths

Repository paths always use `/`. Validation rejects Windows reserved device names, trailing dots or spaces, and characters that Windows cannot store. The same rules apply on every platform so a tree created on Linux can be checked out on Windows and macOS.

## Case

On case-insensitive filesystems, Atlas refuses a working copy or checkout that contains two paths that differ only by case.

## File modes

Trees record `100644` or `100755`. Unix checkouts apply the executable bit. Windows has no equivalent mode bit, so scans keep the mode already recorded for that path and treat new files as `100644`.

## Permissions

Secret files, keyring material, and server keys are restricted to the current user: mode `0600`/`0700` on Unix, and a current-user ACL on Windows.

## Atomic replace

Object and remote updates write a temporary file and then replace the destination, including when the destination already exists.
