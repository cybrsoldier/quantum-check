#!/usr/bin/env bash
# The GitHub Action: downloads Quantum Check, checks a folder and writes the
# report to the job. It never stops the job by itself.
set -uo pipefail

stopped() {
  echo "::warning::Quantum Check did not run: $1"
  exit 0
}

case "$RUNNER_OS" in
  Linux) os=linux ;;
  macOS) os=darwin ;;
  Windows) os=windows ;;
  *) stopped "there is no download for $RUNNER_OS" ;;
esac
arch=amd64
if [ "$RUNNER_ARCH" = ARM64 ] && [ "$os" != windows ]; then arch=arm64; fi
ending=tar.gz program=quantum-check
if [ "$os" = windows ]; then ending=zip program=quantum-check.exe; fi
name=quantum-check_${CHECK_VERSION}_${os}_${arch}
source=${QUANTUM_CHECK_DOWNLOADS:-https://github.com/cybrsoldier/quantum-check/releases/download}/v$CHECK_VERSION

work=$(mktemp -d "$RUNNER_TEMP/quantum-check.XXXXXX") || stopped "no room for temporary files"
start=$PWD
cd "$work" || stopped "no room for temporary files"
for file in "$name.$ending" SHA256SUMS; do
  curl --fail --silent --show-error --location --retry 3 --output "$file" "$source/$file"
  # Some versions of curl end with 0 after a missing page when they may retry.
  [ -s "$file" ] || stopped "$file could not be downloaded"
done
sum=sha256sum
command -v sha256sum > /dev/null || sum="shasum -a 256"
grep -F " $name.$ending" SHA256SUMS > expected || stopped "the download has no checksum"
$sum -c expected > /dev/null || stopped "the download does not match its checksum"
if [ -z "${QUANTUM_CHECK_DOWNLOADS:-}" ] && command -v gh > /dev/null; then
  # The signed record says that this repository built the file.
  gh attestation verify "$name.$ending" --repo cybrsoldier/quantum-check > /dev/null || stopped "the download has no valid build record"
fi
unpack=tar
# The tar of Windows opens zip files. The one in Git for Windows does not.
if [ "$os" = windows ]; then unpack=$(cygpath -u "$SYSTEMROOT")/System32/tar.exe; fi
"$unpack" -xf "$name.$ending" || stopped "the download could not be opened"
cd "$start" || stopped "the folder to check is gone"

read -r -a options <<< "$CHECK_OPTIONS"
if [ -n "${CHECK_BASELINE:-}" ]; then options+=(--baseline "$CHECK_BASELINE"); fi
"$work/$name/$program" code --sarif "$work/quantum-check.sarif" ${options[@]+"${options[@]}"} -- "$CHECK_PATH" > "$work/report.txt"
status=$?
# Text from the checked code, such as the reason in a comment, is not read as
# a workflow command.
token=$(od -An -N16 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')
token=${token:-quantum-check-$RANDOM$RANDOM$RANDOM$RANDOM}
echo "::stop-commands::$token"
cat "$work/report.txt"
echo "::$token::"
if [ "$status" -gt 2 ] || [ ! -s "$work/quantum-check.sarif" ]; then stopped "it ended with code $status"; fi

{
  echo "### Quantum Check"
  echo '```text'
  head -c 900000 "$work/report.txt" # A summary may have 1 MiB.
  echo
  echo '```'
} >> "$GITHUB_STEP_SUMMARY"
sarif=$work/quantum-check.sarif
if [ "$os" = windows ]; then sarif=$(cygpath -w "$sarif"); fi
{
  echo "sarif=$sarif"
  # The file counts what can stop the job. Before 0.7.0 every finding in it was
  # at risk, apart from the dates of certificates.
  count=$(grep -E '^ *"quantum-check/at-risk": [0-9]+$' "$work/quantum-check.sarif" | grep -oE '[0-9]+$')
  if [ -z "$count" ]; then count=$(grep '"ruleId": ' "$work/quantum-check.sarif" | grep -vc certificate-expiry); fi
  echo "at-risk=$count"
} >> "$GITHUB_OUTPUT"
