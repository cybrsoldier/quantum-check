#!/usr/bin/env bash
# Prepares the packages of a published release: scripts/packages.sh 0.4.0
# It writes the version and the checksums into the files for Homebrew and Scoop,
# and puts the programs for the Docker image in image/. It needs the GitHub CLI.
set -euo pipefail
version=$1
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  echo "Give a version such as 0.4.0." >&2
  exit 1
}
cd "$(dirname "$0")/.."
page=https://github.com/cybrsoldier/quantum-check
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

get() { # A missing page must stop this, also with a curl that ends with 0.
  curl --fail --silent --show-error --location --retry 3 --output "$work/$2" "$1" && [ -s "$work/$2" ]
}
sum=sha256sum
command -v sha256sum > /dev/null || sum="shasum -a 256"

get "$page/archive/refs/tags/v$version.tar.gz" source.tar.gz
get "$page/releases/download/v$version/SHA256SUMS" SHA256SUMS
for arch in amd64 arm64; do
  get "$page/releases/download/v$version/quantum-check_${version}_linux_$arch.tar.gz" "quantum-check_${version}_linux_$arch.tar.gz"
done
(cd "$work" && grep _linux_ SHA256SUMS > expected && $sum -c expected)
for arch in amd64 arm64; do # The signed record says that this repository built the file.
  gh attestation verify "$work/quantum-check_${version}_linux_$arch.tar.gz" --repo cybrsoldier/quantum-check > /dev/null
done

rm -rf image
for arch in amd64 arm64; do
  name=quantum-check_${version}_linux_$arch
  tar -xzf "$work/$name.tar.gz" -C "$work"
  mkdir -p "image/$arch"
  (cd "$work/$name" && mv quantum-check LICENSE NOTICE THIRD_PARTY_NOTICES.md licenses examples "$OLDPWD/image/$arch/")
done

source=$($sum "$work/source.tar.gz" | cut -d ' ' -f 1)
windows=$(awk '/_windows_amd64\.zip$/ { print $1 }' "$work/SHA256SUMS")
[ ${#source} = 64 ] && [ ${#windows} = 64 ]
change() { # sed -i differs between Linux and macOS.
  sed -E "$1" "$2" > "$work/changed" && cat "$work/changed" > "$2"
}
change "s|(/tags/v)[0-9.]+(\.tar\.gz)|\1$version\2|; s|^  sha256 \".*\"|  sha256 \"$source\"|" Formula/quantum-check.rb
change "s|(\"version\": \")[0-9.]+|\1$version|; s|(/v)[0-9.]+(/quantum-check_)[0-9.]+|\1$version\2$version|; s|(\"extract_dir\": \"quantum-check_)[0-9.]+|\1$version|; s|(\"hash\": \")[0-9a-f]+|\1$windows|" bucket/quantum-check.json
