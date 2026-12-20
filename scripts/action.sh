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

# Text from the checked code, such as the reason in a comment, is not read as
# a workflow command.
token=$(od -An -N16 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')
token=${token:-quantum-check-$RANDOM$RANDOM$RANDOM$RANDOM}

read -r -a options <<< "$CHECK_OPTIONS"

# With compare-with-base, the version that the pull request starts from is the
# baseline. It goes to a temporary folder, through a git folder of its own, so
# the files and the history of the job stay as they are.
base_version() {
  here=(git -c "safe.directory=$PWD")
  base=$CHECK_BASE_SHA
  head=$("${here[@]}" rev-parse HEAD) || return 1
  parents=$("${here[@]}" cat-file commit HEAD | sed -n '/^$/q; s/^parent //p')
  if [ "$head" = "${GITHUB_SHA:-}" ] && [ "$(wc -l <<< "$parents")" -eq 2 ]; then
    # GitHub tests a merge. Its first parent is the version that it merges
    # into, which can be newer than the one in the event.
    base=$(head -n 1 <<< "$parents")
  elif common=$(gh api "repos/$GITHUB_REPOSITORY/compare/$base...$head" --jq .merge_base_commit.sha 2> /dev/null) && [ -n "$common" ]; then
    base=$common
  fi
  mkdir "$work/base" || return 1
  if "${here[@]}" cat-file -e "$base^{tree}" 2> /dev/null; then
    folder=$("${here[@]}" rev-parse --absolute-git-dir) || return 1
  else
    folder=$work/base.git
    git init --quiet --bare "$folder" || return 1
    # git takes the token from the environment, so no command line shows it. The
    # empty value first drops a header that is set already: GitHub refuses two.
    key=http.$GITHUB_SERVER_URL/.extraheader
    header="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$GH_TOKEN" | base64 | tr -d '\n')"
    GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=$key GIT_CONFIG_VALUE_0='' GIT_CONFIG_KEY_1=$key GIT_CONFIG_VALUE_1=$header \
      git --git-dir="$folder" fetch --quiet --no-tags --depth=1 "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" "$base" || return 1
  fi
  export GIT_INDEX_FILE=$work/base.index GIT_LFS_SKIP_SMUDGE=1
  here=(git -c "safe.directory=*" --git-dir="$folder" --work-tree="$work/base")
  "${here[@]}" read-tree "$base" && "${here[@]}" checkout-index --all --quiet
}
if [ "${CHECK_COMPARE:-false}" = true ]; then
  if [ -z "${CHECK_BASE_SHA:-}" ]; then
    echo "Quantum Check: this run has no pull request, so there is no base version to compare with."
  elif problem=$(base_version 2>&1); then
    CHECK_BASELINE=$work/base/$CHECK_PATH
  else
    echo "::stop-commands::$token"
    printf '%s\n' "$problem"
    echo "::$token::"
    echo "::warning::Quantum Check could not read the base version of this pull request, so every finding counts."
  fi
fi
if [ -n "${CHECK_BASELINE:-}" ]; then options+=(--baseline "$CHECK_BASELINE"); fi
help=$("$work/$name/$program" code --help 2>&1)
supported() {
  if grep -q -e "-$1 " <<< "$help"; then return 0; fi
  echo "::notice::Quantum Check $CHECK_VERSION has no option --$1, so that part is left out."
  return 1
}
if [ "${CHECK_ANNOTATIONS:-false}" = true ] && supported annotations; then options+=(--annotations "$work/annotations.txt"); fi
if [ "${CHECK_COMMENT:-false}" = true ] && [ -n "${CHECK_PULL_REQUEST:-}" ] && supported comment; then options+=(--comment "$work/comment.md"); fi
"$work/$name/$program" code --sarif "$work/quantum-check.sarif" ${options[@]+"${options[@]}"} -- "$CHECK_PATH" > "$work/report.txt"
status=$?
rm -rf "$work/base" "$work/base.git"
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
# The program has written these so that they hold one command in each line.
if [ -s "$work/annotations.txt" ]; then cat "$work/annotations.txt"; fi

# One comment for each checked folder. Later runs change it.
write_comment() {
  first=$(head -n 1 "$work/comment.md") # Only letters and digits of the program.
  earlier=$(gh api --paginate "repos/$GITHUB_REPOSITORY/issues/$CHECK_PULL_REQUEST/comments?per_page=100" \
    --jq ".[] | select(.user.login == \"github-actions[bot]\" and (.body | startswith(\"$first\"))) | .id") || return 1
  earlier=$(head -n 1 <<< "$earlier")
  if [ -n "$earlier" ]; then
    gh api --silent --method PATCH "repos/$GITHUB_REPOSITORY/issues/comments/$earlier" --field body=@- < "$work/comment.md"
  elif grep -q '^| ' "$work/comment.md"; then # Without a finding there is nothing to say.
    gh api --silent "repos/$GITHUB_REPOSITORY/issues/$CHECK_PULL_REQUEST/comments" --field body=@- < "$work/comment.md"
  fi
}
if [ -s "$work/comment.md" ] && ! problem=$(write_comment 2>&1); then
  echo "::notice::Quantum Check could not write its comment. The job needs the permission pull-requests write, which a pull request from a fork does not have. The summary of this run has the report."
fi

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
