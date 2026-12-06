#!/bin/sh
# New4 secret scanner (B3). See secret-scan.mjs for modes. Prints only file:line type first4, never a value.
# Pre-commit: scan/secret-scan.sh --staged
exec node "$(cd "$(dirname "$0")" && pwd)/secret-scan.mjs" "$@"
