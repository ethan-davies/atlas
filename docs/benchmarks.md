# Benchmarks

`atlas-bench` builds a deterministic monorepo and prints JSON timings.

```
cargo run -p atlas-bench --release -- --files 400 --commits 4 --scopes 3 --seed 1
```

## Parameters

| Flag | Default | Meaning |
| --- | --- | --- |
| `--files` | 400 | Files written before the first commit |
| `--commits` | 4 | Total commits, including the import |
| `--scopes` | 3 | Directory groups used to spread paths |
| `--seed` | 1 | Content and edit selection seed |

CI runs the default fixture. For a large monorepo, raise `--files` and keep `--seed` fixed so two runs are comparable:

```
cargo run -p atlas-bench --release -- --files 50000 --commits 20 --scopes 8 --seed 1
```

Reported fields are `generate_ms`, `commit_ms`, `status_ms`, `log_ms`, `verify_ms`, and `checkout_ms`. Compare numbers only across runs with the same flags, toolchain, and machine class.

## Fuzzing

```
cargo +nightly fuzz build
bash fuzz/run-campaign.sh 30
```

On Windows:

```
pwsh fuzz/run-campaign.ps1 -Seconds 30
```

Each target in `fuzz/targets.txt` runs for the given number of seconds. CI builds every target and runs a short campaign.
