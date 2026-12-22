#!/bin/sh
# Builds the downloads for one version into dist/: scripts/release.sh 0.1.0
set -eu
version=$1
grep -q "^var version = \"$version\"$" cmd/quantum-check/main.go || {
  echo "Set version to \"$version\" in cmd/quantum-check/main.go first." >&2
  exit 1
}
grep -q "^    default: \"$version\"$" action.yml || {
  echo "Set the version to \"$version\" in action.yml first." >&2
  exit 1
}
grep -q "^      \"version\": \"$version\",$" .claude-plugin/marketplace.json || {
  echo "Set the version to \"$version\" in .claude-plugin/marketplace.json first." >&2
  exit 1
}
for file in README.md docs/mcp.md; do
  grep -q "cybrsoldier/quantum-check#v$version " "$file" || {
    echo "Set the version of the skill to \"$version\" in $file first." >&2
    exit 1
  }
done
for file in README.md docs/github-action.md; do
  if grep "uses: cybrsoldier/quantum-check@v" "$file" | grep -qv "@v$version$"; then
    echo "Set the version of the action to \"$version\" in $file first." >&2
    exit 1
  fi
done
mkdir dist
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os=${target%/*} arch=${target#*/}
  name=quantum-check_${version}_${os}_${arch}
  program=quantum-check
  if [ "$os" = windows ]; then program=quantum-check.exe; fi
  mkdir "dist/$name"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -o "dist/$name/$program" ./cmd/quantum-check
  cp -R README.md LICENSE NOTICE THIRD_PARTY_NOTICES.md SECURITY.md CONTRIBUTING.md CODE_OF_CONDUCT.md licenses docs examples skills "dist/$name/"
  mkdir "dist/$name/fixes"
  cp fixes/*.md "dist/$name/fixes/"
  if [ "$os" = windows ]; then
    (cd dist && zip -qr "$name.zip" "$name")
  else
    tar -czf "dist/$name.tar.gz" -C dist "$name"
  fi
  rm -r "dist/$name"
done
cd dist
sha256sum ./*.tar.gz ./*.zip | sed 's|\./||' > SHA256SUMS
