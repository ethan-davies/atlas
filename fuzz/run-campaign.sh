#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")" && pwd)"
seconds="${1:-30}"
while IFS= read -r target; do
  [[ -z "$target" ]] && continue
  mkdir -p "$root/corpus/$target"
  cargo fuzz run "$target" -- -max_total_time="$seconds" -print_final_stats=1
done < "$root/targets.txt"
