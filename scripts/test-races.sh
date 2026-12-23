#!/usr/bin/env bash
# Runs one part of the tests of the package code with the check for data races.
# All of them in one run take almost the ten minutes that Go allows. Each test
# is in exactly one part.
#
#   scripts/test-races.sh 1 4    the first of four parts
set -euo pipefail
cd "$(dirname "$0")/.."
part=$1 parts=$2
all=$(go test -race -list . ./code | grep -E '^(Test|Fuzz|Example)')
picked=$(awk -v part="$part" -v parts="$parts" 'NR % parts == part % parts' <<< "$all")
test -n "$picked"
echo "Part $part of $parts: $(wc -l <<< "$picked") of $(wc -l <<< "$all") tests"
go test -race -timeout 20m -run "^($(paste -s -d '|' - <<< "$picked"))\$" ./code
