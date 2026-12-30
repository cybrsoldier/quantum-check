#!/usr/bin/env bash
# The GitHub Action: downloads Quantum Check, checks a folder and writes the
# report to the job. It never stops the job by itself.
set -uo pipefail
GITHUB_SERVER_URL=${GITHUB_SERVER_URL:-https://github.com}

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
keep='' badge='' # Only the SARIF file and the badge are for later steps.
# shellcheck disable=SC2317,SC2329 # It runs at the end.
clean_up() {
  local file
  for file in "$work"/*; do
    if [ "$file" != "$keep" ] && [ "$file" != "$badge" ]; then rm -rf "$file" 2> /dev/null; fi
  done
}
trap clean_up EXIT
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
  if [ "$GITHUB_SERVER_URL" = https://github.com ]; then
    # The signed record says that this repository built the file.
    gh attestation verify "$name.$ending" --repo cybrsoldier/quantum-check > /dev/null || stopped "the download has no valid build record"
  else # The token of another server is not for github.com.
    echo "::notice::Quantum Check matches its checksum. Its signed build record was not read, because that needs a sign in at github.com."
  fi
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

# Shows text that is not from this script.
show() {
  echo "::stop-commands::$token"
  printf '%s\n' "$1"
  echo "::$token::"
}

read -r -d '' -a options <<< "$CHECK_OPTIONS"
help=$("$work/$name/$program" code --help 2>&1)

# gh asks the server of this job, which can be a GitHub Enterprise Server.
host=${GITHUB_SERVER_URL#*://}
host=${host%%/*}
if [ -n "$host" ]; then export GH_HOST=$host GH_ENTERPRISE_TOKEN=${GH_TOKEN:-}; fi

# With compare-with-base, the version that the pull request starts from is the
# baseline. It goes to a temporary folder, with an index of its own, so the
# files and the history of the job stay as they are. No hook of the job runs.
mkdir "$work/empty"
job_git() { git -c "safe.directory=*" -c "core.hooksPath=$work/empty" -c core.fsmonitor=false "$@"; }

# Writes one version to a folder: its git folder, the version, the folder to
# write to, and where the job has the same repository.
written=0
write_version() {
  local from=$4 to=$3 version=$2 line place inner rules=all
  local here=(job_git "--git-dir=$1" "--work-tree=$3")
  mkdir -p "$to" || return 1
  export GIT_INDEX_FILE=$work/index.$((written += 1)) GIT_LFS_SKIP_SMUDGE=1
  "${here[@]}" read-tree "$version" || return 1
  if [ "$(job_git -C "$from" config --type=bool core.sparseCheckout)" = true ]; then # Only what the job has.
    rules=sparse
    if ! printf 'a\0' | (unset GIT_INDEX_FILE; job_git -C "$from" sparse-checkout check-rules -z) > /dev/null 2>&1; then
      rules=all # git before 2.41 cannot say it.
      touch "$work/whole"
    fi
  fi
  if [ "$rules" = sparse ]; then
    "${here[@]}" ls-files -z | (unset GIT_INDEX_FILE; job_git -C "$from" sparse-checkout check-rules -z) |
      "${here[@]}" checkout-index --force --quiet -z --stdin || return 1
  else
    # Two names can be the same file on macOS and Windows, so --force.
    "${here[@]}" checkout-index --all --force --quiet || return 1
  fi
  # Submodules: mode, version, number, a tab and the place, which can hold any
  # character but zero. So zero and the line end change places for grep.
  while IFS= read -r -d '' line; do
    place=${line#*$'\t'}
    if [ ! -e "$from/$place/.git" ]; then continue; fi # The job does not have it either.
    line=${line#160000 }
    if inner=$(job_git -C "$from/$place" rev-parse --absolute-git-dir) && job_git "--git-dir=$inner" cat-file -e "${line%% *}^{tree}" 2> /dev/null; then
      write_version "$inner" "${line%% *}" "$to/$place" "$from/$place" || return 1
    else
      echo missing >> "$work/submodules"
    fi
  done < <("${here[@]}" ls-files --stage -z | LC_ALL=C tr '\n\0' '\0\n' | LC_ALL=C grep -a '^160000 ' | LC_ALL=C tr '\n\0' '\0\n')
}
base_version() {
  local top next inside base head parents common folder key header
  inside=$(cd -- "$CHECK_PATH" && pwd -P) || return 1
  top=$(job_git -C "$inside" rev-parse --show-toplevel) || return 1
  while next=$(job_git -C "$top" rev-parse --show-superproject-working-tree) && [ -n "$next" ]; do top=$next; done
  top=$(cd "$top" && pwd -P) || return 1
  inside=${inside#"$top"}
  base=$CHECK_BASE_SHA
  head=$(job_git -C "$top" rev-parse HEAD) || return 1
  parents=$(job_git -C "$top" cat-file commit HEAD | sed -n '/^$/q; s/^parent //p')
  if [ "${GITHUB_EVENT_NAME:-}" = pull_request ] && [ "$head" = "${GITHUB_SHA:-}" ] && [ "$(wc -l <<< "$parents")" -eq 2 ]; then
    # GitHub tests a merge. Its first parent is the version that it merges
    # into, which can be newer than the one in the event.
    base=$(head -n 1 <<< "$parents")
  elif common=$(gh api "repos/$GITHUB_REPOSITORY/compare/$base...$head" --jq .merge_base_commit.sha 2> /dev/null) && [ -n "$common" ]; then
    base=$common
  fi
  # A clone without all files would fetch them one by one.
  if [ -z "$(job_git -C "$top" config --get-regexp '^remote\..*\.promisor$')" ] && job_git -C "$top" cat-file -e "$base^{tree}" 2> /dev/null; then
    folder=$(job_git -C "$top" rev-parse --absolute-git-dir) || return 1
  else
    folder=$work/base.git
    job_git init --quiet --bare "$folder" || return 1
    # git takes the token from the environment, so no command line shows it. The
    # empty value first drops a header that is set already: GitHub refuses two.
    key=http.$GITHUB_SERVER_URL/.extraheader
    header="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$GH_TOKEN" | base64 | tr -d '\n')"
    GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=$key GIT_CONFIG_VALUE_0='' GIT_CONFIG_KEY_1=$key GIT_CONFIG_VALUE_1=$header \
      job_git --git-dir="$folder" fetch --quiet --no-tags --depth=1 "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" "$base" || return 1
  fi
  write_version "$folder" "$base" "$work/base" "$top" || return 1
  # A folder that is new, or was something else before, starts empty.
  printf '%s' "$work/empty" > "$work/place"
  if next=$(cd "$work/base" && pwd -P) && [ "$(cd "$work/base$inside" 2> /dev/null && pwd -P)" = "$next$inside" ]; then
    printf '%s' "$work/base$inside" > "$work/place"
  fi
}
if [ "${CHECK_COMPARE:-false}" = true ]; then
  if [ -z "${CHECK_BASE_SHA:-}" ]; then
    echo "Quantum Check: this run has no pull request, so there is no base version to compare with."
  elif ! grep -q "or a folder with an earlier version" <<< "$help"; then
    echo "::notice::Quantum Check $CHECK_VERSION cannot compare with the base version. Version 0.8.0 and later can."
  elif problem=$(base_version 2>&1); then
    CHECK_BASELINE=$(cat "$work/place")
    if [ -e "$work/whole" ]; then
      echo "::notice::git on this runner is older than 2.41, so findings outside of the folders that this job has are shown as removed."
    fi
    if [ -s "$work/submodules" ]; then
      echo "::notice::The base version of $(grep -c '' "$work/submodules") submodules is not in this job, so what is in them counts as new."
    fi
  else
    show "$problem"
    echo "::warning::Quantum Check could not read the base version of this pull request, so every finding counts."
  fi
fi
if [ -n "${CHECK_BASELINE:-}" ]; then options+=(--baseline "$CHECK_BASELINE"); fi
supported() {
  if grep -q -e "-$1 " <<< "$help"; then return 0; fi
  echo "::notice::Quantum Check $CHECK_VERSION has no option --$1, so that part is left out."
  return 1
}
if [ "${CHECK_ANNOTATIONS:-false}" = true ] && supported annotations; then options+=(--annotations "$work/annotations.txt"); fi
if [ "${CHECK_COMMENT:-false}" = true ] && [ -n "${CHECK_PULL_REQUEST:-}" ] && supported comment; then options+=(--comment "$work/comment.md"); fi
if [ -n "${CHECK_DATES:-}${CHECK_DATES_ON:-}" ] || [ "${CHECK_FAIL_ON_DATES:-false}" = true ]; then
  if supported dates; then options+=(--dates "${CHECK_DATES:-all}" --dates-on "${CHECK_DATES_ON:-}"); fi
fi
if [ "${CHECK_BADGE:-false}" = true ] && supported badge; then options+=(--badge "$work/quantum-check.svg"); fi
if [ -n "${CHECK_SINCE:-}" ] && supported since; then options+=(--since "$CHECK_SINCE"); fi
"$work/$name/$program" code --sarif "$work/quantum-check.sarif" ${options[@]+"${options[@]}"} -- "$CHECK_PATH" > "$work/report.txt"
status=$?
show "$(cat "$work/report.txt")"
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
if [ -s "$work/comment.md" ]; then
  if ! command -v gh > /dev/null; then
    echo "::notice::Quantum Check could not write its comment, because the program gh is not here. The summary of this run has the report."
  elif ! problem=$(write_comment 2>&1); then
    show "$problem"
    if grep -qE 'HTTP 40[134]|not accessible' <<< "$problem"; then
      echo "::notice::Quantum Check could not write its comment. The job needs the permission pull-requests write, which a pull request from a fork does not have. The summary of this run has the report."
    else
      echo "::notice::Quantum Check could not write its comment. The lines above say why. The summary of this run has the report."
    fi
  fi
fi

sarif=$work/quantum-check.sarif
if [ -s "$work/quantum-check.svg" ]; then badge=$work/quantum-check.svg; fi
shown=$badge
if [ "$os" = windows ]; then
  sarif=$(cygpath -w "$sarif")
  if [ -n "$badge" ]; then shown=$(cygpath -w "$badge"); fi
fi
{
  echo "sarif=$sarif"
  echo "badge=$shown"
  passed=$(grep -E '^ *"quantum-check/passed-dates": [0-9]+,?$' "$work/quantum-check.sarif" | grep -oE '[0-9]+')
  echo "passed-dates=$passed"
  # The file counts what can stop the job. Before 0.7.0 every finding in it was
  # at risk, apart from the dates of certificates.
  count=$(grep -E '^ *"quantum-check/at-risk": [0-9]+,?$' "$work/quantum-check.sarif" | grep -oE '[0-9]+')
  if [ -z "$count" ]; then count=$(grep '"ruleId": ' "$work/quantum-check.sarif" | grep -vc certificate-expiry); fi
  echo "at-risk=$count"
} >> "$GITHUB_OUTPUT"
keep=$work/quantum-check.sarif
exit 0
