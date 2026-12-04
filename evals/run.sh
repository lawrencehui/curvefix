#!/usr/bin/env bash
# Layer 3: the engine on real open-source repos, pinned to a commit.
# For each repo: scan and compare P0 findings to evals/expected/<repo>.txt,
# apply fixes to a copy, show the diff, and for Go repos build and vet the
# fixed copy in Docker, comparing vet with the unfixed baseline.
# Usage: evals/run.sh [workdir]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CF="$HERE/../skills/curvefix/scripts/curvefix.py"
W="${1:-$(mktemp -d)}"; mkdir -p "$W"; cd "$W"
fail=0

while read -r repo sha goimg; do
  [[ -z "$repo" || "$repo" == \#* ]] && continue
  name="${repo#*/}"
  if [ ! -d "$name" ]; then
    git init -q "$name" && git -C "$name" fetch -q --depth 1 "https://github.com/$repo" "$sha" && git -C "$name" checkout -q FETCH_HEAD
  fi
  got=$(python3 "$CF" scan "$name" --json --fail-on none | python3 -c '
import json,sys
for f in json.load(sys.stdin):
    if f["priority"]=="P0": print(f["rule_id"], f["path"]+":"+str(f["line"]), "fixable" if f["fixable"] else "report")' | sort)
  want=$(sort "$HERE/expected/$name.txt")
  if [ "$got" == "$want" ]; then echo "PASS $repo findings"; else echo "FAIL $repo findings"; diff <(echo "$want") <(echo "$got") || true; fail=1; fi
  rm -rf "fixed-$name"; cp -R "$name" "fixed-$name"
  python3 "$CF" fix "fixed-$name" --write >/dev/null
  git -C "fixed-$name" --no-pager diff --stat | tail -1
  if [ "$goimg" != "-" ]; then
    out=$(docker run --rm -v "$W":/e -v cf-gomod:/go/pkg/mod -e GOTOOLCHAIN=local -e GOFLAGS=-mod=mod "$goimg" sh -c "
      cd /e/$name && go vet ./... >/tmp/base.txt 2>&1; b=\$?
      cd /e/fixed-$name && go build ./... >/dev/null 2>&1; bb=\$?; go vet ./... >/tmp/fix.txt 2>&1; f=\$?
      echo build=\$bb vet_base=\$b vet_fixed=\$f; grep -v '^go: downloading' /tmp/base.txt >/tmp/b2; grep -v '^go: downloading' /tmp/fix.txt >/tmp/f2; diff /tmp/b2 /tmp/f2 >/dev/null && echo vet_same || { echo vet_diff; diff /tmp/b2 /tmp/f2 | head -5; }" 2>/dev/null | grep -v '^go: downloading')
    echo "$out" | sed "s|^|  $name: |"
    if ! echo "$out" | grep -q "build=0" || ! echo "$out" | grep -q "vet_same"; then echo "FAIL $repo build/vet"; fail=1; else echo "PASS $repo build/vet"; fi
  fi
done < "$HERE/repos.txt"
exit $fail
