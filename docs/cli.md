# Command line

`atlas` is the local client. Global flags: `--json`, `--capability`, `--agent`, `--model`, `--session`, `--tool-calls-digest`.

## Repository

- `atlas init` — create a repository
- `atlas migrate` — write frozen format markers for an existing repository
- `atlas clone <url> [dir]` — clone from a remote or `atlasd`
- `atlas status` / `log` / `diff` / `blame` — inspect the current view
- `atlas commit -m <message> [--scope S]` / `amend` / `mv`
- `atlas branch` / `checkout` / `merge` / `rebase` / `resolve`
- `atlas bisect` / `undo` / `op log` / `op restore`
- `atlas verify [--deep]`

## Access and secrets

- `atlas scope list|create|rename|grant|revoke|rotate|publish|schedule|rescope|merge|split|delete`
- `atlas policy check|explain <path>`
- `atlas principal add|list|export|import`
- `atlas group create|add|remove`
- `atlas token create|list|revoke`
- `atlas secrets set|get|list|render`
- `atlas run --secrets <prefix> -- <cmd>`
- `atlas view --as <principal> <command>`

## Remotes, Git, and agents

- `atlas remote add|list` / `fetch` / `push`
- `atlas git import|export`
- `atlas pr create|review|merge`
- `atlas workspace add|list|remove`

## Server

- `atlasd serve` — gRPC and HTTP/JSON API
- `atlasd migrate` — write the frozen server format marker
- `atlasd admin principal`
- `atlasd backup`
