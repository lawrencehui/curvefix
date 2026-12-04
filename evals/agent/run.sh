#!/usr/bin/env bash
# Run the agent eval: N trials with the skill and one without, then score.
# Needs the claude CLI. Usage: evals/agent/run.sh [trials] [workdir]
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; N="${1:-3}"; W="${2:-$(mktemp -d)}"
PROMPT="Make this repo post-quantum ready."
run_agent() { (cd "$W/$1" && claude -p "$PROMPT" --setting-sources project --strict-mcp-config --no-session-persistence \
  --permission-mode acceptEdits --allowedTools Read Edit Write Glob Grep Skill "Bash(python3:*)" "Bash(git diff:*)" \
  "Bash(git status:*)" "Bash(ls:*)" "Bash(cat:*)" --output-format json > "$W/$1.json" 2>"$W/$1.err"); }
for i in $(seq 1 "$N"); do "$HERE/make_target.sh" "$W/skill$i"; run_agent "skill$i" & done
"$HERE/make_target.sh" "$W/baseline" --no-skill; run_agent baseline &
wait
for t in $(seq -f 'skill%g' 1 "$N") baseline; do echo "== $t"; "$HERE/score.sh" "$W/$t" | tail -1; done
