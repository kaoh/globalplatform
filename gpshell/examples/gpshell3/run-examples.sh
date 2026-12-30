#!/usr/bin/env bash
set -euo pipefail

if [[ "${1:-}" == "--help" ]]; then
    echo "Usage: run-examples [--reader NAME]"
    exit 0
fi

directory="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$directory/example-card.sh"
prepare_card "$@"
for example in install dap dm; do
    ( source "$directory/$example.sh" )
done
